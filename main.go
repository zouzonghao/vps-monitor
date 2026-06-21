package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"gopkg.in/yaml.v3"
)

type ServerConfig struct {
	Name    string `yaml:"name"`
	Host    string `yaml:"host"`
	Port    int    `yaml:"port"`
	SSHUser string `yaml:"ssh_user"`
	SSHKey  string `yaml:"ssh_key"`
}

type Config struct {
	SSHKey          string         `yaml:"ssh_key"`
	SSHUser         string         `yaml:"ssh_user"`
	ConnectTimeout  int            `yaml:"connect_timeout"`
	CommandTimeout  int            `yaml:"command_timeout"`
	RefreshInterval int            `yaml:"refresh_interval"`
	MaxRefreshTime  *int           `yaml:"max_refresh_time"`
	MaxConcurrency  int            `yaml:"max_concurrency"`
	KnownHostsFile  string         `yaml:"known_hosts_file"`
	Servers         []ServerConfig `yaml:"servers"`
}

type VPS struct {
	Name string
	Host string
	Port int

	CPU        string
	Mem        string
	Disk       string
	Uptime     string
	UptimeSecs uint64
	RXSpeed    string
	TXSpeed    string
	RXTotal    string
	TXTotal    string
	Online     bool
	Dead       bool
	LastErr    string

	CPUPct   float64
	MemPct   float64
	DiskPct  float64
	RXSpeedB float64
	TXSpeedB float64
	RXTotalB uint64
	TXTotalB uint64

	client      *ssh.Client
	clientMu    sync.Mutex
	prevCPU     cpuSample
	prevNet     NetSample
	failCount   int
	keyMismatch bool

	mu sync.Mutex
}

var ErrHostKeyMismatch = errors.New("host key mismatch (possible MITM)")

type cpuSample struct {
	idle  uint64
	total uint64
	valid bool
}

type NetSample struct {
	RXBytes uint64
	TXBytes uint64
	Time    time.Time
}

const remoteCmd = `echo "=S="; awk '/^cpu /{print; exit}' /proc/stat; ` +
	`echo "=M="; awk '/^MemTotal:|^MemAvailable:/{print}' /proc/meminfo; ` +
	`echo "=D="; df -P -l / 2>/dev/null; ` +
	`echo "=U="; cat /proc/uptime; ` +
	`echo "=N="; awk -F'[: ]+' '$2!="lo" && $2 !~ /^(docker|veth|br-)/ {rx+=$3; tx+=$11} END {print rx+0, tx+0}' /proc/net/dev`

// ==================== 工具函数 ====================

func expandPath(p string) string {
	if strings.HasPrefix(p, "~") {
		usr, err := user.Current()
		if err == nil {
			return filepath.Join(usr.HomeDir, p[1:])
		}
	}
	return p
}

func normalizeHostport(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if port == "22" {
		return host
	}
	return "[" + host + "]:" + port
}

func checkFilePerm(path string, errMsg string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s %s (please chmod 600)", errMsg, path)
	}
	return nil
}

// ==================== 配置加载 ====================

func loadConfig(path string) (*Config, error) {
	if err := checkFilePerm(path, "config file is world-readable, refusing to load"); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	if cfg.SSHKey == "" {
		cfg.SSHKey = "~/.ssh/id_ed25519"
	}
	if cfg.SSHUser == "" {
		cfg.SSHUser = "root"
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = 5
	}
	if cfg.CommandTimeout == 0 {
		cfg.CommandTimeout = 10
	}
	if cfg.RefreshInterval == 0 {
		cfg.RefreshInterval = 5
	}
	if cfg.MaxRefreshTime == nil {
		defaultMaxRefreshTime := 60
		cfg.MaxRefreshTime = &defaultMaxRefreshTime
	}
	if cfg.MaxConcurrency == 0 {
		cfg.MaxConcurrency = 20
	}
	if cfg.KnownHostsFile == "" {
		usr, err := user.Current()
		if err == nil {
			cfg.KnownHostsFile = filepath.Join(usr.HomeDir, ".ssh", "known_hosts")
		}
	}

	cfg.SSHKey = expandPath(cfg.SSHKey)
	return &cfg, nil
}

// ==================== SSH 与 TOFU 校验 ====================

var (
	knownHostsWriteMu sync.Mutex
	signerCacheMu     sync.Mutex
	signerCache       = make(map[string]ssh.Signer)
)

func getSigner(keyPath string) (ssh.Signer, error) {
	signerCacheMu.Lock()
	signer, ok := signerCache[keyPath]
	signerCacheMu.Unlock()
	if ok {
		return signer, nil
	}

	if err := checkFilePerm(keyPath, "private key is world-readable, refusing to load"); err != nil {
		return nil, err
	}

	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read SSH key %s: %w", keyPath, err)
	}
	signer, err = ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parse SSH key %s: %w", keyPath, err)
	}

	signerCacheMu.Lock()
	signerCache[keyPath] = signer
	signerCacheMu.Unlock()
	return signer, nil
}

func buildSSHConfig(cfg *Config, server ServerConfig) (*ssh.ClientConfig, error) {
	keyPath := cfg.SSHKey
	if server.SSHKey != "" {
		keyPath = expandPath(server.SSHKey)
	}
	userName := cfg.SSHUser
	if server.SSHUser != "" {
		userName = server.SSHUser
	}

	signer, err := getSigner(keyPath)
	if err != nil {
		return nil, err
	}

	cb, err := knownhosts.New(cfg.KnownHostsFile)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("load known_hosts: %w", err)
	}

	hostKeyCallback := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if cb != nil {
			err := cb(hostname, remote, key)
			if err == nil {
				return nil
			}
			var kErr *knownhosts.KeyError
			if errors.As(err, &kErr) && len(kErr.Want) > 0 {
				return ErrHostKeyMismatch
			}
		}

		knownHostsWriteMu.Lock()
		defer knownHostsWriteMu.Unlock()

		normalized := normalizeHostport(hostname)
		line := fmt.Sprintf("%s %s %s\n", normalized, key.Type(), base64.StdEncoding.EncodeToString(key.Marshal()))
		f, ferr := os.OpenFile(cfg.KnownHostsFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if ferr != nil {
			return fmt.Errorf("failed to open known_hosts: %w", ferr)
		}
		defer f.Close()
		if _, werr := f.WriteString(line); werr != nil {
			return fmt.Errorf("failed to write to known_hosts: %w", werr)
		}
		return nil
	}

	return &ssh.ClientConfig{
		User:            userName,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeyCallback,
		Timeout:         time.Duration(cfg.ConnectTimeout) * time.Second,
	}, nil
}

// ==================== SSH 连接管理 ====================

func dialWithTimeout(ctx context.Context, addr string, config *ssh.ClientConfig, timeout time.Duration) (*ssh.Client, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	if tcpConn, ok := conn.(*net.TCPConn); ok {
		tcpConn.SetKeepAlive(true)
		tcpConn.SetKeepAlivePeriod(30 * time.Second)
	}

	deadline := time.Now().Add(timeout)
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(sshConn, chans, reqs), nil
}

func (v *VPS) getClient(ctx context.Context, config *ssh.ClientConfig, connectTimeout time.Duration) (*ssh.Client, error) {
	v.clientMu.Lock()
	defer v.clientMu.Unlock()

	if v.client != nil {
		return v.client, nil
	}

	addr := net.JoinHostPort(v.Host, strconv.Itoa(v.Port))
	client, err := dialWithTimeout(ctx, addr, config, connectTimeout)
	if err != nil {
		return nil, err
	}
	v.client = client
	return v.client, nil
}

func (v *VPS) closeClient() {
	v.clientMu.Lock()
	defer v.clientMu.Unlock()
	if v.client != nil {
		v.client.Close()
		v.client = nil
	}
}

func runWithTimeout(ctx context.Context, session *ssh.Session, cmd string, timeout time.Duration) (string, error) {
	var stdout bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = io.Discard

	done := make(chan error, 1)
	go func() {
		done <- session.Run(cmd)
	}()

	select {
	case err := <-done:
		session.Close()
		if err != nil {
			var exitErr *ssh.ExitError
			if errors.As(err, &exitErr) && stdout.Len() > 0 {
				return strings.TrimSpace(stdout.String()), nil
			}
			return strings.TrimSpace(stdout.String()), err
		}
		return strings.TrimSpace(stdout.String()), nil
	case <-time.After(timeout):
		session.Close()
		<-done
		return "", fmt.Errorf("command timed out after %v", timeout)
	case <-ctx.Done():
		session.Close()
		<-done
		return "", ctx.Err()
	}
}

// ==================== 采集逻辑 ====================

func collectVPS(ctx context.Context, vps *VPS, sshConfig *ssh.ClientConfig, connectTimeout, cmdTimeout, refreshInterval time.Duration) {
	client, derr := vps.getClient(ctx, sshConfig, connectTimeout)
	if derr != nil {
		vps.mu.Lock()
		vps.Online = false
		if errors.Is(derr, ErrHostKeyMismatch) {
			vps.keyMismatch = true
			vps.LastErr = ErrHostKeyMismatch.Error()
		} else {
			vps.LastErr = fmt.Sprintf("connect failed: %v", derr)
		}
		vps.failCount++
		if vps.failCount >= 3 {
			vps.Dead = true
		}
		vps.mu.Unlock()
		return
	}

	session, serr := client.NewSession()
	if serr != nil {
		vps.closeClient()
		vps.mu.Lock()
		vps.Online = false
		vps.LastErr = fmt.Sprintf("session creation failed: %v", serr)
		vps.failCount++
		if vps.failCount >= 3 {
			vps.Dead = true
		}
		vps.mu.Unlock()
		return
	}

	output, err := runWithTimeout(ctx, session, remoteCmd, cmdTimeout)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		vps.closeClient()
		vps.mu.Lock()
		vps.Online = false
		vps.LastErr = fmt.Sprintf("command execution failed: %v", err)
		vps.failCount++
		if vps.failCount >= 3 {
			vps.Dead = true
		}
		vps.mu.Unlock()
		return
	}

	// Reset stale state after long disconnection
	now := time.Now()
	if !vps.prevNet.Time.IsZero() {
		elapsed := now.Sub(vps.prevNet.Time).Seconds()
		if elapsed > refreshInterval.Seconds()*2 {
			vps.prevCPU.valid = false
			vps.prevNet = NetSample{}
		}
	}

	sections := parseSections(output)
	cpuStr, cpuPct := calcCPU(vps, sections["S"])
	memStr, memPct := calcMem(sections["M"])
	diskStr, diskPct := calcDisk(sections["D"])
	uptimeStr, uptimeSecs := calcUptime(sections["U"])

	rx, tx := parseNetDev(sections["N"])

	rxSpeed := "-"
	txSpeed := "-"
	var rxSpeedB, txSpeedB float64

	if !vps.prevNet.Time.IsZero() {
		elapsed := now.Sub(vps.prevNet.Time).Seconds()
		if rx < vps.prevNet.RXBytes || tx < vps.prevNet.TXBytes {
			// Counter reset, skip this round
		} else if elapsed > 0 {
			rxSpeedB = float64(rx-vps.prevNet.RXBytes) / elapsed
			txSpeedB = float64(tx-vps.prevNet.TXBytes) / elapsed
			rxSpeed = formatSpeed(rxSpeedB)
			txSpeed = formatSpeed(txSpeedB)
		}
	}
	vps.prevNet = NetSample{RXBytes: rx, TXBytes: tx, Time: now}
	rxTotal := formatBytes(rx)
	txTotal := formatBytes(tx)

	vps.mu.Lock()
	vps.Online = true
	vps.Dead = false
	vps.LastErr = ""
	vps.failCount = 0
	vps.keyMismatch = false
	vps.CPU = cpuStr
	vps.CPUPct = cpuPct
	vps.Mem = memStr
	vps.MemPct = memPct
	vps.Disk = diskStr
	vps.DiskPct = diskPct
	vps.Uptime = uptimeStr
	vps.UptimeSecs = uptimeSecs
	vps.RXSpeed = rxSpeed
	vps.TXSpeed = txSpeed
	vps.RXSpeedB = rxSpeedB
	vps.TXSpeedB = txSpeedB
	vps.RXTotal = rxTotal
	vps.TXTotal = txTotal
	vps.RXTotalB = rx
	vps.TXTotalB = tx
	vps.mu.Unlock()
}

func parseSections(output string) map[string]string {
	sections := make(map[string]string)
	var currentKey string
	var buf strings.Builder

	for _, line := range strings.Split(output, "\n") {
		if len(line) == 3 && strings.HasPrefix(line, "=") && strings.HasSuffix(line, "=") {
			if currentKey != "" {
				sections[currentKey] = strings.TrimSpace(buf.String())
			}
			currentKey = string(line[1])
			buf.Reset()
			continue
		}
		if currentKey != "" {
			if buf.Len() > 0 {
				buf.WriteByte('\n')
			}
			buf.WriteString(line)
		}
	}
	if currentKey != "" {
		sections[currentKey] = strings.TrimSpace(buf.String())
	}
	return sections
}

func parseCPUStat(s string) (idle, total uint64) {
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)[1:]
			for i, f := range fields {
				n, _ := strconv.ParseUint(f, 10, 64)
				total += n
				if i == 3 || i == 4 {
					idle += n
				}
			}
			return
		}
	}
	return
}

func calcCPU(vps *VPS, stat string) (string, float64) {
	idle, total := parseCPUStat(stat)
	if !vps.prevCPU.valid {
		vps.prevCPU = cpuSample{idle: idle, total: total, valid: true}
		return "0%", 0
	}
	// Detect counter reset (VPS restarted)
	if idle < vps.prevCPU.idle || total < vps.prevCPU.total {
		vps.prevCPU = cpuSample{idle: idle, total: total, valid: true}
		return "0%", 0
	}
	dIdle := idle - vps.prevCPU.idle
	dTotal := total - vps.prevCPU.total
	vps.prevCPU = cpuSample{idle: idle, total: total, valid: true}
	if dTotal == 0 {
		return "0%", 0
	}
	usage := float64(dTotal-dIdle) / float64(dTotal) * 100
	return fmt.Sprintf("%d%%", int(usage+0.5)), usage
}

func calcMem(info string) (string, float64) {
	var total, available uint64
	for _, line := range strings.Split(info, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			total = val
		case "MemAvailable:":
			available = val
		}
	}
	if total == 0 {
		return "0%", 0
	}
	usage := float64(total-available) / float64(total) * 100
	return fmt.Sprintf("%d%%", int(usage+0.5)), usage
}

func calcDisk(dfOut string) (string, float64) {
	lines := strings.Split(strings.TrimSpace(dfOut), "\n")
	if len(lines) == 0 {
		return "0%", 0
	}
	lastLine := strings.TrimSpace(lines[len(lines)-1])
	fields := strings.Fields(lastLine)
	if len(fields) < 5 {
		return "0%", 0
	}
	pctStr := strings.TrimSuffix(fields[4], "%")
	pct, _ := strconv.ParseFloat(pctStr, 64)
	return fmt.Sprintf("%d%%", int(pct+0.5)), pct
}

func calcUptime(uptimeStr string) (string, uint64) {
	fields := strings.Fields(uptimeStr)
	if len(fields) == 0 {
		return "unknown", 0
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return "unknown", 0
	}
	days := int(secs) / 86400
	hours := (int(secs) % 86400) / 3600
	if days > 0 {
		return fmt.Sprintf("%dd", days), uint64(secs)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh", hours), uint64(secs)
	}
	mins := (int(secs) % 3600) / 60
	return fmt.Sprintf("%dm", mins), uint64(secs)
}

func parseNetDev(output string) (rx, tx uint64) {
	fields := strings.Fields(strings.TrimSpace(output))
	if len(fields) == 2 && !strings.Contains(output, ":") {
		rx, _ = strconv.ParseUint(fields[0], 10, 64)
		tx, _ = strconv.ParseUint(fields[1], 10, 64)
		return
	}

	for _, line := range strings.Split(output, "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		if iface == "lo" ||
			strings.HasPrefix(iface, "docker") ||
			strings.HasPrefix(iface, "veth") ||
			strings.HasPrefix(iface, "br-") {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) >= 10 {
			r, _ := strconv.ParseUint(fields[0], 10, 64)
			t, _ := strconv.ParseUint(fields[8], 10, 64)
			rx += r
			tx += t
		}
	}
	return
}

func formatSpeed(bps float64) string {
	mbps := bps / (1024 * 1024)
	return fmt.Sprintf("%.2f MB/s", mbps)
}

func formatBytes(b uint64) string {
	gb := float64(b) / (1024 * 1024 * 1024)
	return fmt.Sprintf("%.2f GB", gb)
}

func usageColor(pct float64) tcell.Color {
	switch {
	case pct < 50:
		return theme.UsageLow
	case pct <= 90:
		return theme.UsageMid
	default:
		return theme.UsageHigh
	}
}

// ==================== UI 渲染 ====================

// 主题色板：全部使用显式颜色，不依赖终端默认色
var theme = struct {
	// 基础背景
	Bg       tcell.Color // 主背景
	BgAlt    tcell.Color // 交替行/排序列背景
	BgHeader tcell.Color // 表头背景
	FgHeader tcell.Color // 表头文字
	FgNormal tcell.Color // 普通文字
	FgDim    tcell.Color // 次要文字

	// 状态色
	Online  tcell.Color // 在线主机名
	Offline tcell.Color // 离线主机名
	Dead    tcell.Color // 宕机
	Error   tcell.Color // 错误

	// 用量色（低/中/高）
	UsageLow  tcell.Color
	UsageMid  tcell.Color
	UsageHigh tcell.Color

	// 网络色
	RxSpeed tcell.Color
	TxSpeed tcell.Color
	RxTotal tcell.Color
	TxTotal tcell.Color
}{
	Bg:       tcell.ColorBlack,
	BgAlt:    tcell.NewRGBColor(30, 30, 30),
	BgHeader: tcell.NewRGBColor(0, 80, 160),
	FgHeader: tcell.ColorWhite,
	FgNormal: tcell.ColorWhite,
	FgDim:    tcell.NewRGBColor(160, 160, 160),

	Online:  tcell.NewRGBColor(0, 200, 100),
	Offline: tcell.NewRGBColor(255, 180, 0),
	Dead:    tcell.NewRGBColor(255, 60, 60),
	Error:   tcell.NewRGBColor(255, 140, 0),

	UsageLow:  tcell.NewRGBColor(0, 220, 100),
	UsageMid:  tcell.NewRGBColor(255, 180, 0),
	UsageHigh: tcell.NewRGBColor(255, 60, 60),

	RxSpeed: tcell.NewRGBColor(80, 200, 255),
	TxSpeed: tcell.NewRGBColor(0, 230, 160),
	RxTotal: tcell.NewRGBColor(180, 220, 255),
	TxTotal: tcell.NewRGBColor(140, 240, 200),
}

type Monitor struct {
	table       *tview.Table
	sortColumn  int
	sortAsc     bool
	tableCells  [][]*tview.TableCell
	headerCells []*tview.TableCell
}

func (m *Monitor) updateHeaders() {
	headers := []string{"HOST", "CPU", "MEM", "DSK", "UPTIME", "DN/s", "UP/s", "DN Tot", "UP Tot"}
	for i, h := range headers {
		cell := m.headerCells[i]
		if m.sortColumn == i {
			arrow := "↓"
			if m.sortAsc {
				arrow = "↑"
			}
			cell.SetText(fmt.Sprintf("%s(%d) %s", h, i+1, arrow)).
				SetTextColor(theme.FgHeader).
				SetBackgroundColor(theme.BgHeader).
				SetAttributes(tcell.AttrBold)
		} else {
			cell.SetText(fmt.Sprintf("%s(%d)", h, i+1)).
				SetTextColor(theme.FgHeader).
				SetBackgroundColor(theme.Bg).
				SetAttributes(tcell.AttrNone)
		}
	}
}

func (m *Monitor) renderTable(vpsList []VPS) {
	n := len(vpsList)
	indices := make([]int, n)
	for i := range indices {
		indices[i] = i
	}

	if m.sortColumn >= 0 {
		if m.sortColumn == 0 {
			names := make([]string, n)
			for i := range vpsList {
				vpsList[i].mu.Lock()
				names[i] = vpsList[i].Name
				vpsList[i].mu.Unlock()
			}
			sort.Slice(indices, func(i, j int) bool {
				if m.sortAsc {
					return names[indices[i]] < names[indices[j]]
				}
				return names[indices[i]] > names[indices[j]]
			})
		} else {
			keys := make([]float64, n)
			for i := range vpsList {
				vpsList[i].mu.Lock()
				v := &vpsList[i]
				switch m.sortColumn {
				case 1:
					keys[i] = v.CPUPct
				case 2:
					keys[i] = v.MemPct
				case 3:
					keys[i] = v.DiskPct
				case 4:
					keys[i] = float64(v.UptimeSecs)
				case 5:
					keys[i] = v.RXSpeedB
				case 6:
					keys[i] = v.TXSpeedB
				case 7:
					keys[i] = float64(v.RXTotalB)
				case 8:
					keys[i] = float64(v.TXTotalB)
				}
				vpsList[i].mu.Unlock()
			}
			sort.Slice(indices, func(i, j int) bool {
				if m.sortAsc {
					return keys[indices[i]] < keys[indices[j]]
				}
				return keys[indices[i]] > keys[indices[j]]
			})
		}
	}

	m.updateHeaders()

	for newRow, oldIdx := range indices {
		v := &vpsList[oldIdx]
		cells := m.tableCells[newRow]

		for c := 0; c < 9; c++ {
			if c == m.sortColumn {
				cells[c].SetBackgroundColor(theme.BgAlt)
			} else {
				cells[c].SetBackgroundColor(theme.Bg)
			}
		}

		v.mu.Lock()

		var color tcell.Color = theme.Online
		if v.Dead {
			color = theme.Dead
		} else if !v.Online {
			color = theme.Offline
		}

		cells[0].SetText(v.Name).SetTextColor(color).SetAttributes(tcell.AttrBold)

		if v.Dead {
			cells[1].SetText("DEAD").SetTextColor(color).SetAttributes(tcell.AttrBold)
			for c := 2; c < 9; c++ {
				cells[c].SetText("").SetTextColor(color)
			}
		} else if !v.Online {
			cells[1].SetText("ERR").SetTextColor(color).SetAttributes(tcell.AttrBold)
			for c := 2; c < 9; c++ {
				cells[c].SetText("").SetTextColor(color)
			}
		} else {
			cells[1].SetText(v.CPU).SetTextColor(usageColor(v.CPUPct)).SetAttributes(tcell.AttrBold)
			cells[2].SetText(v.Mem).SetTextColor(usageColor(v.MemPct)).SetAttributes(tcell.AttrBold)
			cells[3].SetText(v.Disk).SetTextColor(usageColor(v.DiskPct)).SetAttributes(tcell.AttrBold)
			cells[4].SetText(v.Uptime).SetTextColor(theme.FgNormal).SetAttributes(tcell.AttrBold)
			cells[5].SetText(v.RXSpeed).SetTextColor(theme.RxSpeed).SetAttributes(tcell.AttrBold)
			cells[6].SetText(v.TXSpeed).SetTextColor(theme.TxSpeed).SetAttributes(tcell.AttrBold)
			cells[7].SetText(v.RXTotal).SetTextColor(theme.RxTotal).SetAttributes(tcell.AttrBold)
			cells[8].SetText(v.TXTotal).SetTextColor(theme.TxTotal).SetAttributes(tcell.AttrBold)
		}

		v.mu.Unlock()
	}
}

func (m *Monitor) initTable(vpsList []VPS) {
	m.headerCells = make([]*tview.TableCell, 9)
	for i := 0; i < 9; i++ {
		cell := tview.NewTableCell("").
			SetSelectable(false).
			SetTextColor(theme.FgHeader).
			SetBackgroundColor(theme.Bg).
			SetAlign(tview.AlignCenter)
		m.headerCells[i] = cell
		m.table.SetCell(0, i, cell)
	}
	m.updateHeaders()

	m.tableCells = make([][]*tview.TableCell, len(vpsList))
	for i := range vpsList {
		m.tableCells[i] = make([]*tview.TableCell, 9)
		for c := 0; c < 9; c++ {
			cell := tview.NewTableCell("").
				SetBackgroundColor(theme.Bg)
			if c == 4 {
				cell.SetAlign(tview.AlignCenter)
			} else if c == 0 {
				cell.SetAlign(tview.AlignLeft)
			} else {
				cell.SetAlign(tview.AlignRight)
			}
			m.tableCells[i][c] = cell
			m.table.SetCell(i+1, c, cell)
		}
	}
}

// ==================== 主流程 ====================

func doCollect(ctx context.Context, vps *VPS, sshConfig *ssh.ClientConfig, connectTimeout, cmdTimeout, refreshInterval time.Duration, sem chan struct{}) {
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return
	}
	collectVPS(ctx, vps, sshConfig, connectTimeout, cmdTimeout, refreshInterval)
}

func collectLoop(ctx context.Context, vps *VPS, sshConfig *ssh.ClientConfig, connectTimeout, cmdTimeout, refreshInterval time.Duration, sem chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	doCollect(ctx, vps, sshConfig, connectTimeout, cmdTimeout, refreshInterval, sem)

	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			doCollect(ctx, vps, sshConfig, connectTimeout, cmdTimeout, refreshInterval, sem)
		}
	}
}

func printExitReport(vpsList []VPS) {
	var failed []string
	var mismatchVPs []*VPS
	for i := range vpsList {
		v := &vpsList[i]
		if !v.Online || v.Dead {
			failed = append(failed, fmt.Sprintf("%s: %s", v.Name, v.LastErr))
		}
		if v.keyMismatch {
			mismatchVPs = append(mismatchVPs, v)
		}
	}

	if len(failed) > 0 {
		fmt.Println("\n=== Exit Report ===")
		for _, msg := range failed {
			fmt.Println(msg)
		}
	}

	if len(mismatchVPs) > 0 {
		fmt.Println("\n=== Host Key Mismatch ===")
		fmt.Println("The following servers have changed fingerprints. Please verify safety before proceeding:")
		for _, v := range mismatchVPs {
			target := v.Host
			if v.Port != 22 {
				target = fmt.Sprintf("[%s]:%d", v.Host, v.Port)
			}
			fmt.Printf("  ssh-keygen -R '%s'\n", target)
		}
	}
}

func main() {
	configPath := "config.yaml"
	if len(os.Args) > 1 {
		configPath = os.Args[1]
	}

	cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Load config %s: %v\n", configPath, err)
		os.Exit(1)
	}

	vpsList := make([]VPS, len(cfg.Servers))
	sshConfigs := make([]*ssh.ClientConfig, len(cfg.Servers))
	for i, s := range cfg.Servers {
		sc, err := buildSSHConfig(cfg, s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "SSH config for %s: %v\n", s.Name, err)
			os.Exit(1)
		}
		port := s.Port
		if port == 0 {
			port = 22
		}
		vpsList[i] = VPS{Name: s.Name, Host: s.Host, Port: port}
		sshConfigs[i] = sc
	}

	connectTimeout := time.Duration(cfg.ConnectTimeout) * time.Second
	cmdTimeout := time.Duration(cfg.CommandTimeout) * time.Second
	refreshInterval := time.Duration(cfg.RefreshInterval) * time.Second
	maxRefreshTime := *cfg.MaxRefreshTime

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	app := tview.NewApplication()
	table := tview.NewTable().
		SetBorders(false).
		SetSelectable(true, false).
		SetFixed(1, 0)
	table.SetBackgroundColor(theme.Bg)
	table.SetTitle(fmt.Sprintf(" VPS Monitor | Refresh: %ds | Max: %ds | Sort: [1-9] Toggle | [0] Reset | [q/Ctrl+C] Quit ", cfg.RefreshInterval, maxRefreshTime)).
		SetTitleAlign(tview.AlignLeft).
		SetTitleColor(theme.FgHeader).
		SetBorder(true).
		SetBorderColor(theme.BgHeader)

	m := &Monitor{
		table:      table,
		sortColumn: -1,
		sortAsc:    false,
	}
	m.initTable(vpsList)

	go func() {
		<-sigCh
		cancel()
		app.Stop()
	}()

	if maxRefreshTime > 0 {
		go func() {
			select {
			case <-time.After(time.Duration(maxRefreshTime) * time.Second):
				cancel()
				app.Stop()
			case <-ctx.Done():
			}
		}()
	}

	app.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		switch event.Key() {
		case tcell.KeyCtrlC, tcell.KeyEsc:
			cancel()
			app.Stop()
			return nil
		}
		switch event.Rune() {
		case 'q':
			cancel()
			app.Stop()
			return nil
		case '1', '2', '3', '4', '5', '6', '7', '8', '9':
			col := int(event.Rune() - '1')
			if m.sortColumn == col {
				m.sortAsc = !m.sortAsc
			} else {
				m.sortColumn = col
				m.sortAsc = false
			}
			m.renderTable(vpsList)
		case '0':
			m.sortColumn = -1
			m.sortAsc = false
			m.renderTable(vpsList)
		}
		return event
	})

	sem := make(chan struct{}, cfg.MaxConcurrency)

	var wg sync.WaitGroup
	for i := range vpsList {
		wg.Add(1)
		go collectLoop(ctx, &vpsList[i], sshConfigs[i], connectTimeout, cmdTimeout, refreshInterval, sem, &wg)
	}

	uiTicker := time.NewTicker(1000 * time.Millisecond)
	go func() {
		for {
			select {
			case <-ctx.Done():
				uiTicker.Stop()
				return
			case <-uiTicker.C:
				app.QueueUpdateDraw(func() {
					m.renderTable(vpsList)
				})
			}
		}
	}()

	if err := app.SetRoot(table, true).Run(); err != nil {
		fmt.Fprintf(os.Stderr, "UI error: %v\n", err)
	}

	cancel()
	wg.Wait()

	printExitReport(vpsList)

	for i := range vpsList {
		vpsList[i].closeClient()
	}
}

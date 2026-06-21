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
	MaxConcurrency  int            `yaml:"max_concurrency"`
	KnownHostsFile  string         `yaml:"known_hosts_file"`
	Servers         []ServerConfig `yaml:"servers"`
}

type VPS struct {
	Name string
	Host string
	Port int

	CPU     string
	Mem     string
	Disk    string
	Uptime  string
	RXSpeed string
	TXSpeed string
	RXTotal string
	TXTotal string
	Online  bool
	Dead    bool
	LastErr string

	client      *ssh.Client
	clientMu    sync.Mutex
	prevCPU     cpuSample
	prevNet     NetSample
	failCount   int
	keyMismatch *HostKeyMismatchError

	cells []*tview.TableCell
}

// HostKeyMismatchError 用于携带主机信息，方便生成清理命令
type HostKeyMismatchError struct {
	Host string
	Port int
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("host key mismatch for %s (possible MITM)", e.Host)
}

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

// vpView 用于安全地将数据传递给 UI 线程，避免数据竞争
type vpView struct {
	Name, CPU, Mem, Disk, Uptime, RXSpeed, TXSpeed, RXTotal, TXTotal string
	Online, Dead                                                     bool
}

const remoteCmd = `echo "=S="; head -n 1 /proc/stat; ` +
	`echo "=M="; grep -E "^(MemTotal|MemAvailable):" /proc/meminfo; ` +
	`echo "=D="; df -P -l / 2>/dev/null | tail -n 1 | awk '{print $5}'; ` +
	`echo "=U="; head -n 1 /proc/uptime; ` +
	`echo "=N="; grep -vE "lo:|docker|veth|br-" /proc/net/dev`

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

var knownHostsWriteMu sync.Mutex

func buildSSHConfig(cfg *Config, server ServerConfig) (*ssh.ClientConfig, error) {
	keyPath := cfg.SSHKey
	if server.SSHKey != "" {
		keyPath = expandPath(server.SSHKey)
	}
	userName := cfg.SSHUser
	if server.SSHUser != "" {
		userName = server.SSHUser
	}

	if err := checkFilePerm(keyPath, "private key is world-readable, refusing to load"); err != nil {
		return nil, err
	}

	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read SSH key %s: %w", keyPath, err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parse SSH key %s: %w (if your key has a passphrase, please use ssh-agent)", keyPath, err)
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
				// 捕获 mismatch 并提取端口
				host, portStr, _ := net.SplitHostPort(hostname)
				port, _ := strconv.Atoi(portStr)
				if port == 0 {
					port = 22
				}
				return &HostKeyMismatchError{Host: host, Port: port}
			}
		}

		// TOFU: 未知主机，静默追加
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
	// 使用 DialContext，支持通过 ctx 中断拨号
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
	return client, nil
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

func collectVPS(ctx context.Context, vps *VPS, sshConfig *ssh.ClientConfig, connectTimeout, cmdTimeout time.Duration) {
	client, derr := vps.getClient(ctx, sshConfig, connectTimeout)
	if derr != nil {
		vps.Online = false
		var hkErr *HostKeyMismatchError
		if errors.As(derr, &hkErr) {
			vps.keyMismatch = hkErr
			vps.LastErr = hkErr.Error()
		} else {
			vps.LastErr = fmt.Sprintf("连接失败: %v", derr)
		}
		vps.failCount++
		if vps.failCount >= 3 {
			vps.Dead = true
		}
		return
	}

	session, serr := client.NewSession()
	if serr != nil {
		vps.closeClient()
		vps.Online = false
		vps.LastErr = fmt.Sprintf("创建会话失败: %v", serr)
		vps.failCount++
		if vps.failCount >= 3 {
			vps.Dead = true
		}
		return
	}

	output, err := runWithTimeout(ctx, session, remoteCmd, cmdTimeout)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		vps.closeClient()
		vps.Online = false
		vps.LastErr = fmt.Sprintf("命令执行失败: %v", err)
		vps.failCount++
		if vps.failCount >= 3 {
			vps.Dead = true
		}
		return
	}

	vps.Online = true
	vps.Dead = false
	vps.LastErr = ""
	vps.failCount = 0
	vps.keyMismatch = nil

	sections := parseSections(output)
	vps.CPU = calcCPU(vps, sections["S"])
	vps.Mem = calcMem(sections["M"])
	vps.Disk = calcDisk(sections["D"])
	vps.Uptime = calcUptime(sections["U"])

	rx, tx := parseNetDev(sections["N"])
	now := time.Now()
	if !vps.prevNet.Time.IsZero() {
		elapsed := now.Sub(vps.prevNet.Time).Seconds()
		if elapsed > 0 && rx >= vps.prevNet.RXBytes && tx >= vps.prevNet.TXBytes {
			vps.RXSpeed = formatSpeed(float64(rx-vps.prevNet.RXBytes) / elapsed)
			vps.TXSpeed = formatSpeed(float64(tx-vps.prevNet.TXBytes) / elapsed)
		} else if rx < vps.prevNet.RXBytes || tx < vps.prevNet.TXBytes {
			vps.RXSpeed = "-"
			vps.TXSpeed = "-"
		}
	}
	vps.prevNet = NetSample{RXBytes: rx, TXBytes: tx, Time: now}
	vps.RXTotal = formatBytes(rx)
	vps.TXTotal = formatBytes(tx)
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

func calcCPU(vps *VPS, stat string) string {
	idle, total := parseCPUStat(stat)
	if !vps.prevCPU.valid {
		vps.prevCPU = cpuSample{idle: idle, total: total, valid: true}
		return "0%"
	}
	dIdle := idle - vps.prevCPU.idle
	dTotal := total - vps.prevCPU.total
	vps.prevCPU = cpuSample{idle: idle, total: total, valid: true}
	if dTotal == 0 {
		return "0%"
	}
	usage := float64(dTotal-dIdle) / float64(dTotal) * 100
	return fmt.Sprintf("%d%%", int(usage+0.5))
}

func calcMem(info string) string {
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
		return "0%"
	}
	usage := float64(total-available) / float64(total) * 100
	return fmt.Sprintf("%d%%", int(usage+0.5))
}

func calcDisk(dfOut string) string {
	line := strings.TrimSpace(dfOut)
	if line == "" || !strings.HasSuffix(line, "%") {
		return "0%"
	}
	return line
}

func calcUptime(uptimeStr string) string {
	fields := strings.Fields(uptimeStr)
	if len(fields) == 0 {
		return "unknown"
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return "unknown"
	}
	days := int(secs) / 86400
	hours := (int(secs) % 86400) / 3600
	mins := (int(secs) % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd%dh%dm", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh%dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func parseNetDev(output string) (rx, tx uint64) {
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
	// 转换为 MB/s 并保留2位小数
	mbps := bps / (1024 * 1024)
	return fmt.Sprintf("%.2f MB/s", mbps)
}

func formatBytes(b uint64) string {
	// 转换为 GB 并保留2位小数
	gb := float64(b) / (1024 * 1024 * 1024)
	return fmt.Sprintf("%.2f GB", gb)
}

// usageColor 根据百分比字符串返回对应颜色: <50% 绿, 50-90% 黄, >90% 红
func usageColor(s string) tcell.Color {
	s = strings.TrimSuffix(s, "%")
	v, err := strconv.Atoi(s)
	if err != nil {
		return tcell.ColorWhite
	}
	switch {
	case v < 50:
		return tcell.ColorGreen
	case v <= 90:
		return tcell.ColorYellow
	default:
		return tcell.ColorRed
	}
}

// ==================== UI 渲染 ====================

func initTable(table *tview.Table, vpsList []VPS) {
	headers := []string{"HOST", "CPU", "MEM", "DSK", "UPTIME", "DN/s", "UP/s", "DN Tot", "UP Tot"}
	for i, h := range headers {
		cell := tview.NewTableCell(h).
			SetSelectable(false).
			SetTextColor(tcell.ColorYellow)
		if i == 0 || i == 4 {
			cell.SetAlign(tview.AlignLeft)
		} else {
			cell.SetAlign(tview.AlignRight)
		}
		table.SetCell(0, i, cell)
	}

	for i := range vpsList {
		row := i + 1
		vpsList[i].cells = make([]*tview.TableCell, 9)
		for c := 0; c < 9; c++ {
			cell := tview.NewTableCell("")
			if c == 0 || c == 4 {
				cell.SetAlign(tview.AlignLeft)
			} else {
				cell.SetAlign(tview.AlignRight)
			}
			vpsList[i].cells[c] = cell
			table.SetCell(row, c, cell)
		}
	}
}

// updateVPSRow 独立更新单个 VPS 的 UI 行
func updateVPSRow(cells []*tview.TableCell, v *vpView) {
	var color tcell.Color = tcell.ColorWhite
	if v.Dead {
		color = tcell.ColorRed
	} else if !v.Online {
		color = tcell.ColorYellow
	}

	cells[0].SetText(v.Name).SetTextColor(color)

	if v.Dead {
		cells[1].SetText("DEAD").SetTextColor(color)
		for c := 2; c < 9; c++ {
			cells[c].SetText("").SetTextColor(color)
		}
	} else if !v.Online {
		cells[1].SetText("ERR").SetTextColor(color)
		for c := 2; c < 9; c++ {
			cells[c].SetText("").SetTextColor(color)
		}
	} else {
		cells[1].SetText(v.CPU).SetTextColor(usageColor(v.CPU))
		cells[2].SetText(v.Mem).SetTextColor(usageColor(v.Mem))
		cells[3].SetText(v.Disk).SetTextColor(usageColor(v.Disk))
		cells[4].SetText(v.Uptime).SetTextColor(tcell.ColorWhite)
		cells[5].SetText(v.RXSpeed).SetTextColor(tcell.ColorLightBlue)
		cells[6].SetText(v.TXSpeed).SetTextColor(tcell.ColorLightGreen)
		cells[7].SetText(v.RXTotal).SetTextColor(tcell.ColorWhite)
		cells[8].SetText(v.TXTotal).SetTextColor(tcell.ColorWhite)
	}
}

// ==================== 主流程 ====================

// doCollect 执行单次采集并推送到 UI
func doCollect(ctx context.Context, vps *VPS, sshConfig *ssh.ClientConfig, connectTimeout, cmdTimeout time.Duration, sem chan struct{}, app *tview.Application) {
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return
	}

	collectVPS(ctx, vps, sshConfig, connectTimeout, cmdTimeout)

	// 拷贝当前状态，安全地传给 UI 线程
	view := &vpView{
		Name: vps.Name, CPU: vps.CPU, Mem: vps.Mem, Disk: vps.Disk, Uptime: vps.Uptime,
		RXSpeed: vps.RXSpeed, TXSpeed: vps.TXSpeed, RXTotal: vps.RXTotal, TXTotal: vps.TXTotal,
		Online: vps.Online, Dead: vps.Dead,
	}

	app.QueueUpdateDraw(func() {
		updateVPSRow(vps.cells, view)
	})
}

// collectLoop 每个 VPS 独立的异步循环
func collectLoop(ctx context.Context, vps *VPS, sshConfig *ssh.ClientConfig, connectTimeout, cmdTimeout, refreshInterval time.Duration, sem chan struct{}, app *tview.Application) {
	// 首次立即执行
	doCollect(ctx, vps, sshConfig, connectTimeout, cmdTimeout, sem, app)

	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			doCollect(ctx, vps, sshConfig, connectTimeout, cmdTimeout, sem, app)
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	app := tview.NewApplication()
	table := tview.NewTable().
		SetBorders(false).
		SetSelectable(true, false).
		SetFixed(1, 0)
	table.SetTitle(fmt.Sprintf(" VPS Monitor (Refresh: %ds) - Press 'q' or Ctrl+C to quit ", cfg.RefreshInterval)).
		SetTitleAlign(tview.AlignLeft).
		SetBorder(true)

	initTable(table, vpsList)

	go func() {
		<-sigCh
		cancel()
		app.Stop()
	}()

	app.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		if event.Key() == tcell.KeyCtrlC || event.Key() == tcell.KeyEsc || event.Rune() == 'q' {
			cancel()
			app.Stop()
			return nil
		}
		return event
	})

	// 全局并发信号量，防止 VPS 数量过多时同时发起海量连接
	sem := make(chan struct{}, cfg.MaxConcurrency)

	// 为每个 VPS 启动独立的采集 goroutine
	for i := range vpsList {
		go collectLoop(ctx, &vpsList[i], sshConfigs[i], connectTimeout, cmdTimeout, refreshInterval, sem, app)
	}

	if err := app.SetRoot(table, true).Run(); err != nil {
		fmt.Fprintf(os.Stderr, "UI error: %v\n", err)
	}

	// 退出报告与 Host Key 清理命令生成
	var failed []string
	var mismatchVPs []*VPS
	for i := range vpsList {
		v := &vpsList[i]
		if !v.Online || v.Dead {
			failed = append(failed, fmt.Sprintf("%s: %s", v.Name, v.LastErr))
		}
		if v.keyMismatch != nil {
			mismatchVPs = append(mismatchVPs, v)
		}
	}

	if len(failed) > 0 {
		fmt.Println("\n=== 退出报告 ===")
		for _, msg := range failed {
			fmt.Println(msg)
		}
	}

	if len(mismatchVPs) > 0 {
		fmt.Println("\n=== Host Key Mismatch 清理命令 ===")
		fmt.Println("以下服务器指纹变更，请确认安全后执行：")
		for _, v := range mismatchVPs {
			target := v.Host
			if v.Port != 22 {
				target = fmt.Sprintf("[%s]:%d", v.Host, v.Port)
			}
			fmt.Printf("  ssh-keygen -R '%s'\n", target)
		}
	}

	for i := range vpsList {
		vpsList[i].closeClient()
	}
}

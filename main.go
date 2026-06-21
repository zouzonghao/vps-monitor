package main

import (
	"bytes"
	"context"
	"encoding/base64"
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

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"golang.org/x/crypto/ssh"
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
	MaxRefreshCount int            `yaml:"max_refresh_count"`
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

	// 内部状态
	client    *ssh.Client
	clientMu  sync.Mutex
	prevCPU   cpuSample
	prevNet   NetSample
	failCount int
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

// 远端采集命令：
// 1. 去掉 bash 包裹，直接执行。SSH 默认非交互式不加载 .bashrc。
// 2. 兼容 Alpine/Busybox (无 bash 环境也可运行)
// 3. 不再使用 sleep 1，CPU 差值在本地计算
// 4. df 使用 POSIX 标准 -P
// 5. 只取必要行，将网络传输压缩到极致
const remoteCmd = `echo "=S="; head -n 1 /proc/stat; ` +
	`echo "=M="; grep -E "^(MemTotal|MemAvailable|MemFree|Cached):" /proc/meminfo; ` +
	`echo "=D="; df -P / 2>/dev/null | tail -n 1 | awk "{print \$5}"; ` +
	`echo "=U="; head -n 1 /proc/uptime; ` +
	`echo "=N="; cat /proc/net/dev`

func loadConfig(path string) (*Config, error) {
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
	if cfg.MaxRefreshCount == 0 {
		cfg.MaxRefreshCount = -1 // 0 表示无限刷新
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

func expandPath(p string) string {
	if strings.HasPrefix(p, "~") {
		usr, err := user.Current()
		if err == nil {
			return filepath.Join(usr.HomeDir, p[1:])
		}
	}
	return p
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

	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read SSH key %s: %w", keyPath, err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parse SSH key %s: %w", keyPath, err)
	}

	cb := newTOFUCallback(cfg.KnownHostsFile)

	return &ssh.ClientConfig{
		User:            userName,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: cb.callback,
		Timeout:         time.Duration(cfg.ConnectTimeout) * time.Second,
		ClientVersion:   "SSH-2.0-OpenSSH_9.6", // 伪装 ClientVersion
	}, nil
}

// ==================== TOFU HostKey Callback ====================

type tofuCallback struct {
	knownHostsPath string
	mu             sync.Mutex
	cache          map[string]ssh.PublicKey
}

func newTOFUCallback(knownHostsPath string) *tofuCallback {
	return &tofuCallback{
		knownHostsPath: knownHostsPath,
		cache:          make(map[string]ssh.PublicKey),
	}
}

func (t *tofuCallback) callback(hostname string, remote net.Addr, key ssh.PublicKey) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	addr := hostname
	if host, _, err := net.SplitHostPort(hostname); err == nil {
		addr = host
	}

	// 1. 检查内存缓存
	if pinned, ok := t.cache[addr]; ok {
		if !bytes.Equal(pinned.Marshal(), key.Marshal()) {
			// 内存中不匹配，可能是 VPS 刚重装，更新内存缓存
			fmt.Fprintf(os.Stderr, "  [warn] host key changed in memory for %s. Accepting new key.\n", addr)
			t.cache[addr] = key
		}
		return nil
	}

	// 2. 检查 known_hosts 文件
	existingKey, err := t.loadFromKnownHosts(addr)
	if err != nil {
		return err
	}

	if existingKey != nil {
		if bytes.Equal(existingKey.Marshal(), key.Marshal()) {
			// 完全匹配
			t.cache[addr] = key
			return nil
		}

		// 发现 known_hosts 里的记录不匹配！
		// 打印警告，并自动更新 known_hosts 文件
		fmt.Fprintf(os.Stderr, "  [warn] host key mismatch for %s in known_hosts. Server may have been reinstalled. Updating key...\n", addr)
		if err := t.updateKnownHosts(addr, key); err != nil {
			// 如果更新失败，为了安全起见拒绝连接
			return fmt.Errorf("failed to update known_hosts for %s: %w", addr, err)
		}
		t.cache[addr] = key
		return nil
	}

	// 3. 首次连接：写入 known_hosts
	fmt.Fprintf(os.Stderr, "  [info] first connection to %s. Adding to known_hosts.\n", addr)
	if err := t.appendToKnownHosts(addr, key); err != nil {
		fmt.Fprintf(os.Stderr, "  [warn] failed to persist host key for %s: %v\n", addr, err)
	}
	t.cache[addr] = key
	return nil
}

func (t *tofuCallback) loadFromKnownHosts(addr string) (ssh.PublicKey, error) {
	if t.knownHostsPath == "" {
		return nil, nil
	}
	data, err := os.ReadFile(t.knownHostsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		hosts := strings.Split(fields[0], ",")
		matched := false
		for _, h := range hosts {
			if strings.TrimSpace(h) == addr {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			continue
		}
		return parsed, nil
	}
	return nil, nil
}

// updateKnownHosts 重写 known_hosts 文件，删除指定 addr 的旧记录，写入新记录
func (t *tofuCallback) updateKnownHosts(addr string, key ssh.PublicKey) error {
	if t.knownHostsPath == "" {
		return nil
	}
	data, err := os.ReadFile(t.knownHostsPath)
	if err != nil {
		return err
	}

	var newLines []string
	for _, line := range strings.Split(string(data), "\n") {
		trimmedLine := strings.TrimSpace(line)
		if trimmedLine == "" || strings.HasPrefix(trimmedLine, "#") {
			newLines = append(newLines, line)
			continue
		}
		fields := strings.Fields(trimmedLine)
		if len(fields) < 3 {
			newLines = append(newLines, line)
			continue
		}
		hosts := strings.Split(fields[0], ",")
		isMatch := false
		for _, h := range hosts {
			if strings.TrimSpace(h) == addr {
				isMatch = true
				break
			}
		}
		// 如果不是当前 addr 的记录，原样保留
		if !isMatch {
			newLines = append(newLines, line)
		}
	}

	// 追加新记录
	newKeyLine := fmt.Sprintf("%s %s %s", addr, key.Type(), base64.StdEncoding.EncodeToString(key.Marshal()))
	newLines = append(newLines, newKeyLine)

	// 写回文件
	content := strings.Join(newLines, "\n")
	return os.WriteFile(t.knownHostsPath, []byte(content), 0600)
}

func (t *tofuCallback) appendToKnownHosts(addr string, key ssh.PublicKey) error {
	if t.knownHostsPath == "" {
		return nil
	}
	line := fmt.Sprintf("%s %s %s\n", addr, key.Type(), base64.StdEncoding.EncodeToString(key.Marshal()))
	f, err := os.OpenFile(t.knownHostsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

// ==================== SSH 连接管理 ====================

func dialWithTimeout(addr string, config *ssh.ClientConfig, timeout time.Duration) (*ssh.Client, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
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

func (v *VPS) getClient(config *ssh.ClientConfig, connectTimeout time.Duration) (*ssh.Client, error) {
	v.clientMu.Lock()
	defer v.clientMu.Unlock()

	if v.client != nil {
		sess, err := v.client.NewSession()
		if err == nil {
			sess.Close()
			return v.client, nil
		}
		v.client.Close()
		v.client = nil
	}

	addr := fmt.Sprintf("%s:%d", v.Host, v.Port)
	client, err := dialWithTimeout(addr, config, connectTimeout)
	if err != nil {
		return nil, err
	}
	go v.keepalive(client)
	v.client = client
	return client, nil
}

func (v *VPS) keepalive(client *ssh.Client) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		if err != nil {
			return
		}
	}
}

func (v *VPS) closeClient() {
	v.clientMu.Lock()
	defer v.clientMu.Unlock()
	if v.client != nil {
		v.client.Close()
		v.client = nil
	}
}

// runWithTimeout 带超时和上下文中断的命令执行
func runWithTimeout(ctx context.Context, session *ssh.Session, cmd string, timeout time.Duration) (string, error) {
	pr, pw := io.Pipe()
	session.Stdout = pw

	done := make(chan struct{})
	var runErr error
	go func() {
		runErr = session.Run(cmd)
		pw.Close()
		close(done)
	}()

	var buf bytes.Buffer
	copyDone := make(chan struct{})
	go func() {
		io.Copy(&buf, pr)
		close(copyDone)
	}()

	select {
	case <-done:
		<-copyDone
		return strings.TrimSpace(buf.String()), runErr
	case <-time.After(timeout):
		session.Close()
		// 防止死锁：给底层 goroutine 1秒钟的退出时间
		select {
		case <-done:
			<-copyDone
		case <-time.After(1 * time.Second):
		}
		return "", fmt.Errorf("command timed out after %v", timeout)
	case <-ctx.Done(): // 支持被 Context 取消（如 Ctrl+C）
		session.Close()
		select {
		case <-done:
			<-copyDone
		case <-time.After(1 * time.Second):
		}
		return "", ctx.Err()
	}
}

// ==================== 采集逻辑 ====================

func collectVPS(ctx context.Context, vps *VPS, sshConfig *ssh.ClientConfig, connectTimeout, cmdTimeout time.Duration) {
	var output string
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		select {
		case <-ctx.Done():
			return
		default:
		}
		client, derr := vps.getClient(sshConfig, connectTimeout)
		if derr != nil {
			err = derr
			time.Sleep(time.Second)
			continue
		}
		session, serr := client.NewSession()
		if serr != nil {
			err = serr
			vps.clientMu.Lock()
			if vps.client != nil {
				vps.client.Close()
				vps.client = nil
			}
			vps.clientMu.Unlock()
			time.Sleep(time.Second)
			continue
		}
		// 传入 ctx，使得 Ctrl+C 能立即中断阻塞的命令
		output, err = runWithTimeout(ctx, session, remoteCmd, cmdTimeout)
		session.Close()
		if err == nil {
			break
		}
		fmt.Fprintf(os.Stderr, "  [%s] attempt %d: %v\n", vps.Name, attempt+1, err)
	}

	if err != nil {
		if ctx.Err() != nil {
			return // 上下文取消，不标记失败
		}
		vps.Online = false
		vps.failCount++
		if vps.failCount >= 3 {
			vps.Dead = true
		}
		fmt.Fprintf(os.Stderr, "  [%s] failed: %v\n", vps.Name, err)
		return
	}

	vps.Online = true
	vps.Dead = false
	vps.failCount = 0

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
	sections := map[string]string{}
	keys := []string{"S", "M", "D", "U", "N"}
	for _, key := range keys {
		marker := "=" + key + "="
		start := strings.Index(output, marker)
		if start == -1 {
			continue
		}
		start += len(marker)
		end := len(output)
		for _, k2 := range keys {
			if k2 == key {
				continue
			}
			m2 := "=" + k2 + "="
			if pos := strings.Index(output[start:], m2); pos != -1 {
				if start+pos < end {
					end = start + pos
				}
			}
		}
		sections[key] = strings.TrimSpace(output[start:end])
	}
	return sections
}

func parseCPUStat(s string) (idle, total uint64) {
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)[1:]
			for i, f := range fields {
				if i >= 8 {
					break
				}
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

// calcMem 增加了老内核兜底逻辑
func calcMem(info string) string {
	var total, available, memFree, cached uint64
	hasAvailable := false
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
			hasAvailable = true
		case "MemFree:":
			memFree = val
		case "Cached:":
			cached = val
		}
	}
	if total == 0 {
		return "0%"
	}
	// 如果内核不支持 MemAvailable，则使用 MemFree + Cached 兜底
	if !hasAvailable {
		available = memFree + cached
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
	switch {
	case bps < 1024:
		return fmt.Sprintf("%.0f B/s", bps)
	case bps < 1024*1024:
		return fmt.Sprintf("%.0f KB/s", bps/1024)
	case bps < 1024*1024*1024:
		return fmt.Sprintf("%.0f MB/s", bps/(1024*1024))
	default:
		return fmt.Sprintf("%.1f GB/s", bps/(1024*1024*1024))
	}
}

func formatBytes(b uint64) string {
	switch {
	case b < 1024:
		return fmt.Sprintf("%d B", b)
	case b < 1024*1024:
		return fmt.Sprintf("%d KB", b/1024)
	case b < 1024*1024*1024:
		return fmt.Sprintf("%d MB", b/(1024*1024))
	case b < 1024*1024*1024*1024:
		return fmt.Sprintf("%d GB", b/(1024*1024*1024))
	default:
		return fmt.Sprintf("%.1f TB", float64(b)/(1024*1024*1024*1024))
	}
}

// ==================== 渲染 ====================

const (
	altScreenOn  = "\033[?1049h"
	altScreenOff = "\033[?1049l"
	cursorHome   = "\033[H"
	clearToEnd   = "\033[J"
)

func enterAltScreen() {
	os.Stdout.WriteString(altScreenOn)
}

func exitAltScreen() {
	os.Stdout.WriteString(altScreenOff)
}

func renderTable(results []VPS) {
	var buf bytes.Buffer
	buf.WriteString(cursorHome)
	buf.WriteString(clearToEnd)

	t := table.NewWriter()
	t.SetOutputMirror(&buf)
	t.SetStyle(table.StyleRounded)
	t.Style().Options.DrawBorder = true
	t.Style().Options.SeparateColumns = true
	t.Style().Options.SeparateRows = false
	t.Style().Title.Align = text.AlignCenter

	t.SetTitle("VPS Monitor")
	t.AppendHeader(table.Row{"HOST", "CPU", "MEM", "DSK", "UP", "RX/s", "TX/s", "RX Tot", "TX Tot"})

	t.SetColumnConfigs([]table.ColumnConfig{
		{Number: 1, Align: text.AlignLeft, AlignHeader: text.AlignLeft},
		{Number: 2, Align: text.AlignRight, AlignHeader: text.AlignRight},
		{Number: 3, Align: text.AlignRight, AlignHeader: text.AlignRight},
		{Number: 4, Align: text.AlignRight, AlignHeader: text.AlignRight},
		{Number: 5, Align: text.AlignLeft, AlignHeader: text.AlignLeft},
		{Number: 6, Align: text.AlignRight, AlignHeader: text.AlignRight},
		{Number: 7, Align: text.AlignRight, AlignHeader: text.AlignRight},
		{Number: 8, Align: text.AlignRight, AlignHeader: text.AlignRight},
		{Number: 9, Align: text.AlignRight, AlignHeader: text.AlignRight},
	})

	for i := range results {
		v := &results[i]
		if v.Dead {
			t.AppendRow(table.Row{v.Name, "DEAD", "", "", "", "", "", "", ""})
		} else if !v.Online {
			t.AppendRow(table.Row{v.Name, "ERR", "", "", "", "", "", "", ""})
		} else {
			t.AppendRow(table.Row{v.Name, v.CPU, v.Mem, v.Disk, v.Uptime, v.RXSpeed, v.TXSpeed, v.RXTotal, v.TXTotal})
		}
	}

	t.Render()
	os.Stdout.Write(buf.Bytes())
}

// ==================== 主流程 ====================

func collectAll(ctx context.Context, vpsList []VPS, sshConfigs []*ssh.ClientConfig, connectTimeout, cmdTimeout time.Duration, maxConcurrency int) {
	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup
	for i := range vpsList {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer func() { <-sem; wg.Done() }()
			collectVPS(ctx, &vpsList[idx], sshConfigs[idx], connectTimeout, cmdTimeout)
		}(i)
	}
	wg.Wait()
}

func reprobeDead(ctx context.Context, vpsList []VPS, sshConfigs []*ssh.ClientConfig, connectTimeout, cmdTimeout time.Duration, maxConcurrency int) {
	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup
	for i := range vpsList {
		if !vpsList[i].Dead {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer func() { <-sem; wg.Done() }()
			vpsList[idx].failCount = 0
			collectVPS(ctx, &vpsList[idx], sshConfigs[idx], connectTimeout, cmdTimeout)
		}(i)
	}
	wg.Wait()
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

	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	enterAltScreen()
	defer exitAltScreen()
	defer func() {
		for i := range vpsList {
			vpsList[i].closeClient()
		}
	}()

	fmt.Fprintf(os.Stderr, "Monitoring %d VPS (refresh=%ds, max=%d)...\n",
		len(vpsList), cfg.RefreshInterval, cfg.MaxRefreshCount)

	collectAll(ctx, vpsList, sshConfigs, connectTimeout, cmdTimeout, cfg.MaxConcurrency)
	renderTable(vpsList)

	ticker := time.NewTicker(time.Duration(cfg.RefreshInterval) * time.Second)
	defer ticker.Stop()

	maxRefresh := cfg.MaxRefreshCount
	count := 1
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if maxRefresh > 0 && count >= maxRefresh {
			break
		}
		if count%10 == 0 {
			reprobeDead(ctx, vpsList, sshConfigs, connectTimeout, cmdTimeout, cfg.MaxConcurrency)
		}
		collectAll(ctx, vpsList, sshConfigs, connectTimeout, cmdTimeout, cfg.MaxConcurrency)
		renderTable(vpsList)
		count++
	}
}

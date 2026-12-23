package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// Shared 32-byte key (must match your Flutter app key)
var folderKey = []byte("MyVpnSecretKey2026JamaicaOpenWrt")

var (
	folderInstallMu sync.Mutex
	lastTraffic atomic.Int64
	activeConns atomic.Int32
	bufPool     = sync.Pool{
		New: func() any {
			b := make([]byte, 32*1024)
			return &b
		},
	}
)

const (
	folderPath     = "/etc/myvpn/active.folder"
	tunConfigPath  = "/etc/myvpn/tun2socks.yml"
	localSocksAddr = "127.0.0.1:1080"
	apiListenAddr  = "192.168.8.1:8080"
)

type ServerProfile struct {
	Name             string `json:"name"`
	ProxyHost        string `json:"proxy_host"`
	ProxyPort        int    `json:"proxy_port"`
	ConnectionMethod string `json:"connection_method,omitempty"`
	UseTLS           bool   `json:"use_tls"`
	SNI              string `json:"sni"`
	Payload          string `json:"payload"`
	SSHHost          string `json:"ssh_host"`
	SSHPort          int    `json:"ssh_port"`
	SSHUser          string `json:"ssh_user"`
	SSHPass          string `json:"ssh_pass"`
}

type ConfigFolder struct {
	FolderName string          `json:"folder_name"`
	ExpiresAt  int64           `json:"expires_at"`
	AutoStart  bool            `json:"auto_start"`
	Profiles   []ServerProfile `json:"profiles"`
}

type DaemonState struct {
	mu           sync.RWMutex
	Running      bool     `json:"running"`
	Status       string   `json:"status"`
	FolderName   string   `json:"folder_name"`
	ActiveIndex  int      `json:"active_index"`
	ActiveName   string   `json:"active_name"`
	ExpiresAt    int64    `json:"expires_at"`
	TotalConfigs int      `json:"total_configs"`
	Logs         []string `json:"logs"`

	folder     *ConfigFolder
	stopChan   chan struct{}
	engineDone chan struct{}
	rotateChan chan struct{}
	tunCmd     *exec.Cmd
	sshClient  *ssh.Client
	socksLn    net.Listener
}

var state = &DaemonState{
	Status: "IDLE",
	Logs:   make([]string, 0, 100),
}

func addLog(msg string) {
	state.mu.Lock()
	defer state.mu.Unlock()
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), msg)
	fmt.Println(line)
	if len(state.Logs) >= 100 {
		state.Logs = state.Logs[1:]
	}
	state.Logs = append(state.Logs, line)
}

func clearLogs() {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.Logs = make([]string, 0, 100)
}

func decryptFolder(cipherB64 string) (*ConfigFolder, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cipherB64))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(folderKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, fmt.Errorf("invalid folder data")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(plain, &envelope); err != nil {
		return nil, err
	}
	var folder ConfigFolder
	if err := json.Unmarshal(plain, &folder); err != nil {
		return nil, err
	}
	// Older app-generated folders may omit auto_start. Preserve their former
	// behavior: packages without the field start automatically.
	autoStartValue, hasAutoStart := envelope["auto_start"]
	if !hasAutoStart || bytes.Equal(bytes.TrimSpace(autoStartValue), []byte("null")) {
		folder.AutoStart = true
	}
	if err := validateFolder(&folder); err != nil {
		return nil, err
	}
	return &folder, nil
}

func validateFolder(folder *ConfigFolder) error {
	if folder == nil { return fmt.Errorf("folder is missing") }
	if strings.TrimSpace(folder.FolderName) == "" { return fmt.Errorf("folder_name is required") }
	if folder.ExpiresAt < 0 { return fmt.Errorf("expires_at cannot be negative") }
	if len(folder.Profiles) == 0 { return fmt.Errorf("folder must contain at least one profile") }
	if len(folder.Profiles) > 64 { return fmt.Errorf("folder exceeds the 64-profile limit") }
	for i, p := range folder.Profiles {
		prefix := fmt.Sprintf("profile %d", i+1)
		if strings.TrimSpace(p.Name) == "" { return fmt.Errorf("%s: name is required", prefix) }
		if strings.TrimSpace(p.ProxyHost) == "" || strings.ContainsAny(p.ProxyHost, " \t\r\n/") { return fmt.Errorf("%s: proxy_host is invalid", prefix) }
		if p.ProxyPort < 1 || p.ProxyPort > 65535 { return fmt.Errorf("%s: proxy_port must be between 1 and 65535", prefix) }
		if strings.TrimSpace(p.SSHHost) == "" || strings.ContainsAny(p.SSHHost, " \t\r\n/") { return fmt.Errorf("%s: ssh_host is invalid", prefix) }
		if p.SSHPort < 1 || p.SSHPort > 65535 { return fmt.Errorf("%s: ssh_port must be between 1 and 65535", prefix) }
		if strings.TrimSpace(p.SSHUser) == "" || p.SSHPass == "" { return fmt.Errorf("%s: ssh_user and ssh_pass are required", prefix) }
		method := effectiveConnectionMethod(p)
		if !isSupportedConnectionMethod(method) { return fmt.Errorf("%s: unsupported connection_method %q", prefix, method) }
		if method != "tls_direct" && strings.TrimSpace(p.Payload) == "" { return fmt.Errorf("%s: payload is required for %s", prefix, method) }
	}
	return nil
}

func writeFolderAtomically(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil { return fmt.Errorf("create folder directory: %w", err) }
	tmp, err := os.CreateTemp(dir, ".active-folder-*")
	if err != nil { return fmt.Errorf("create temporary folder file: %w", err) }
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil { tmp.Close(); return fmt.Errorf("set folder permissions: %w", err) }
	if _, err := tmp.Write(data); err != nil { tmp.Close(); return fmt.Errorf("write temporary folder: %w", err) }
	if err := tmp.Sync(); err != nil { tmp.Close(); return fmt.Errorf("sync temporary folder: %w", err) }
	if err := tmp.Close(); err != nil { return fmt.Errorf("close temporary folder: %w", err) }
	if err := os.Rename(tmpName, path); err != nil { return fmt.Errorf("activate folder file: %w", err) }
	return nil
}

func loadSavedFolder() error {
	data, err := os.ReadFile(folderPath)
	if err != nil {
		return err
	}
	folder, err := decryptFolder(string(data))
	if err != nil {
		return err
	}
	if err := validateFolder(folder); err != nil {
		return err
	}
	state.mu.Lock()
	state.folder = folder
	state.FolderName = folder.FolderName
	state.ExpiresAt = folder.ExpiresAt
	state.TotalConfigs = len(folder.Profiles)
	state.mu.Unlock()
	return nil
}

func formatPayload(raw string, p ServerProfile) string {
	target := fmt.Sprintf("%s:%d", p.SSHHost, p.SSHPort)
	out := strings.ReplaceAll(raw, "[host_port]", target)
	out = strings.ReplaceAll(out, "[host]", p.SSHHost)
	out = strings.ReplaceAll(out, "[sni]", p.SNI)
	out = strings.ReplaceAll(out, "[protocol]", "HTTP/1.1")
	out = strings.ReplaceAll(out, "[crlf]", "\r\n")
	out = strings.ReplaceAll(out, "\\r\\n", "\r\n")
	if !strings.HasSuffix(out, "\r\n\r\n") {
		out += "\r\n\r\n"
	}
	return out
}

// Pin proxy IP directly to usb0 or wwan0 gateway so tun0 never loops
func pinHostRoute(proxyHost string) string {
	ips, err := net.LookupIP(proxyHost)
	if err != nil || len(ips) == 0 {
		return ""
	}
	targetIP := ips[0].To4().String()
	for _, dev := range []string{"usb0", "wwan0"} {
		out, err := exec.Command("ip", "route", "show", "default", "dev", dev).Output()
		if err == nil && len(out) > 0 {
			fields := strings.Fields(string(out))
			for i, f := range fields {
				if f == "via" && i+1 < len(fields) {
					gw := fields[i+1]
					exec.Command("ip", "route", "replace", targetIP+"/32", "via", gw, "dev", dev).Run()
					return targetIP
				}
			}
			exec.Command("ip", "route", "replace", targetIP+"/32", "dev", dev).Run()
			return targetIP
		}
	}
	return targetIP
}

func effectiveConnectionMethod(p ServerProfile) string {
	if p.ConnectionMethod != "" {
		return p.ConnectionMethod
	}
	// Backward compatibility for folders created before connection_method existed.
	if p.UseTLS {
		return "tls_http_upgrade"
	}
	return "http_upgrade"
}

func isSupportedConnectionMethod(method string) bool {
	return method == "http_upgrade" || method == "tls_http_upgrade" || method == "tls_direct"
}

func dialProfile(p ServerProfile) (*ssh.Client, error) {
	method := effectiveConnectionMethod(p)
	if !isSupportedConnectionMethod(method) {
		return nil, fmt.Errorf("unsupported connection method: %s", method)
	}

	pinnedIP := pinHostRoute(p.ProxyHost)
	dialHost := p.ProxyHost
	if pinnedIP != "" {
		dialHost = pinnedIP
	}
	addr := fmt.Sprintf("%s:%d", dialHost, p.ProxyPort)

	var conn net.Conn
	var err error
	dialer := &net.Dialer{Timeout: 10 * time.Second}

	if method == "tls_http_upgrade" || method == "tls_direct" {
		sni := p.SNI
		if sni == "" {
			sni = p.ProxyHost
		}
		// Preserve the existing TLS compatibility behavior for current profiles.
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("proxy dial failed: %w", err)
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		tcpConn.SetNoDelay(true)
	}

	reader := bufio.NewReader(conn)
	if method != "tls_direct" {
		payload := formatPayload(p.Payload, p)
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write([]byte(payload)); err != nil {
			conn.Close()
			return nil, fmt.Errorf("payload write failed: %w", err)
		}

		statusLine, err := reader.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("proxy response failed: %w", err)
		}
		addLog("Proxy Response: " + strings.TrimSpace(statusLine))
		for {
			line, err := reader.ReadString('\n')
			if err != nil || line == "\r\n" || line == "\n" {
				break
			}
		}
		conn.SetDeadline(time.Time{})
	}

	wsConn := &bufferedConn{Conn: conn, r: reader}
	conn.SetDeadline(time.Now().Add(12 * time.Second))
	sshCfg := &ssh.ClientConfig{
		User:            p.SSHUser,
		Auth:            []ssh.AuthMethod{ssh.Password(p.SSHPass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         12 * time.Second,
	}

	c, chans, reqs, err := ssh.NewClientConn(wsConn, fmt.Sprintf("%s:%d", p.SSHHost, p.SSHPort), sshCfg)
	if err != nil {
		wsConn.Close()
		return nil, fmt.Errorf("SSH handshake failed: %w", err)
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func startLocalSocks(client *ssh.Client) (net.Listener, error) {
	ln, err := net.Listen("tcp", localSocksAddr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSocksConn(c, client)
		}
	}()
	return ln, nil
}

func handleSocksConn(c net.Conn, client *ssh.Client) {
	defer c.Close()
	if activeConns.Load() >= 120 {
		return
	}
	activeConns.Add(1)
	defer activeConns.Add(-1)
	if tcpConn, ok := c.(*net.TCPConn); ok {
		tcpConn.SetNoDelay(true)
	}
	buf := make([]byte, 262)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	nMethods := int(buf[1])
	if _, err := io.ReadFull(c, buf[:nMethods]); err != nil {
		return
	}
	c.Write([]byte{0x05, 0x00})

	if _, err := io.ReadFull(c, buf[:4]); err != nil {
		return
	}
	if buf[1] != 0x01 {
		return
	}
	var host string
	switch buf[3] {
	case 0x01:
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 0x03:
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		dLen := int(buf[0])
		if _, err := io.ReadFull(c, buf[:dLen]); err != nil {
			return
		}
		host = string(buf[:dLen])
	case 0x04:
		if _, err := io.ReadFull(c, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	default:
		return
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])
	target := fmt.Sprintf("%s:%d", host, port)

	remote, err := client.Dial("tcp", target)
	if err != nil {
		c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	copyTrack := func(dst io.Writer, src io.Reader) {
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		buf := *bp
		for {
			nr, er := src.Read(buf)
			if nr > 0 {
				lastTraffic.Store(time.Now().Unix())
				nw, ew := dst.Write(buf[:nr])
				if ew != nil || nr != nw {
					break
				}
			}
			if er != nil {
				break
			}
		}
	}

	go func() {
		copyTrack(remote, c)
		remote.Close()
	}()
	copyTrack(c, remote)
}

func startTunInterface() (*exec.Cmd, error) {
	cmd := exec.Command("hev-socks5-tunnel", tunConfigPath)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	time.Sleep(800 * time.Millisecond)
	exec.Command("ip", "link", "set", "dev", "tun0", "up").Run()
	exec.Command("ip", "route", "replace", "0.0.0.0/1", "dev", "tun0").Run()
	exec.Command("ip", "route", "replace", "128.0.0.0/1", "dev", "tun0").Run()
	return cmd, nil
}

func cleanupTunnel() {
	state.mu.Lock()
	defer state.mu.Unlock()
	exec.Command("ip", "route", "del", "0.0.0.0/1", "dev", "tun0").Run()
	exec.Command("ip", "route", "del", "128.0.0.0/1", "dev", "tun0").Run()
	if state.tunCmd != nil && state.tunCmd.Process != nil {
		state.tunCmd.Process.Kill()
		state.tunCmd.Wait()
		state.tunCmd = nil
	}
	if state.socksLn != nil {
		state.socksLn.Close()
		state.socksLn = nil
	}
	if state.sshClient != nil {
		state.sshClient.Close()
		state.sshClient = nil
	}
}

func isFolderExpired(expiresAt int64, now time.Time) bool {
	return expiresAt > 0 && !now.Before(time.Unix(expiresAt, 0))
}

func waitForStop(stopCh <-chan struct{}, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-stopCh:
		return true
	case <-timer.C:
		return false
	}
}

func expireInstalledFolder() {
	addLog("Subscription expired. Stopping tunnel and removing expired package.")
	cleanupTunnel()
	if err := os.Remove(folderPath); err != nil && !os.IsNotExist(err) {
		addLog("Could not remove expired package: " + err.Error())
	} else {
		addLog("Expired package removed.")
	}
	state.mu.Lock()
	state.folder = nil
	state.TotalConfigs = 0
	state.Status = "EXPIRED"
	state.Running = false
	state.mu.Unlock()
}

func startEngine() {
	state.mu.Lock()
	if state.Running || state.folder == nil || len(state.folder.Profiles) == 0 {
		state.mu.Unlock()
		return
	}
	if err := validateFolder(state.folder); err != nil {
		state.Status = "INVALID_FOLDER"
		state.Running = false
		state.mu.Unlock()
		addLog("Cannot start: " + err.Error())
		return
	}
	if isFolderExpired(state.folder.ExpiresAt, time.Now()) {
		state.mu.Unlock()
		expireInstalledFolder()
		return
	}
	state.Running = true
	state.stopChan = make(chan struct{})
	state.engineDone = make(chan struct{})
	stopCh := state.stopChan
	doneCh := state.engineDone
	state.rotateChan = make(chan struct{}, 1)
	rotateCh := state.rotateChan
	state.mu.Unlock()

	go func() {
		defer close(doneCh)
		idx := 0
		for {
			select {
			case <-stopCh:
				cleanupTunnel()
				state.mu.Lock()
				state.Running = false
				state.Status = "STOPPED"
				state.mu.Unlock()
				addLog("Tunnel stopped by user.")
				return
			default:
			}

			state.mu.RLock()
			folder := state.folder
			state.mu.RUnlock()

			if folder == nil || len(folder.Profiles) == 0 {
				cleanupTunnel()
				state.mu.Lock()
				state.Running = false
				state.Status = "INVALID_FOLDER"
				state.mu.Unlock()
				return
			}
			if isFolderExpired(folder.ExpiresAt, time.Now()) {
				expireInstalledFolder()
				return
			}

			profile := folder.Profiles[idx%len(folder.Profiles)]
			state.mu.Lock()
			state.ActiveIndex = idx % len(folder.Profiles)
			state.ActiveName = profile.Name
			state.Status = "CONNECTING"
			state.mu.Unlock()

			addLog(fmt.Sprintf("Connecting to [%d/%d] %s...", state.ActiveIndex+1, len(folder.Profiles), profile.Name))

			// Each profile gets one attempt. On failure, advance to the next profile.
			sshCli, err := dialProfile(profile)
			if err != nil {
				addLog("Connection failed; moving to next configuration: " + err.Error())
				idx++
				if waitForStop(stopCh, 2*time.Second) {
					cleanupTunnel()
					state.mu.Lock()
					state.Running = false
					state.Status = "STOPPED"
					state.mu.Unlock()
					addLog("Tunnel stopped by user.")
					return
				}
				continue
			}

			socksLn, err := startLocalSocks(sshCli)
			if err != nil {
				sshCli.Close()
				addLog("SOCKS bind error: " + err.Error())
				idx++
				if waitForStop(stopCh, 2*time.Second) {
					cleanupTunnel()
					state.mu.Lock()
					state.Running = false
					state.Status = "STOPPED"
					state.mu.Unlock()
					addLog("Tunnel stopped by user.")
					return
				}
				continue
			}

			tunCmd, err := startTunInterface()
			if err != nil {
				socksLn.Close()
				sshCli.Close()
				addLog("tun0 start error: " + err.Error())
				idx++
				if waitForStop(stopCh, 2*time.Second) {
					cleanupTunnel()
					state.mu.Lock()
					state.Running = false
					state.Status = "STOPPED"
					state.mu.Unlock()
					addLog("Tunnel stopped by user.")
					return
				}
				continue
			}

			state.mu.Lock()
			state.sshClient = sshCli
			state.socksLn = socksLn
			state.tunCmd = tunCmd
			state.Status = "CONNECTED"
			state.mu.Unlock()
			addLog("Connected! Routing LAN traffic through " + profile.Name)

			lastTraffic.Store(time.Now().Unix())
			kaDone := make(chan struct{})
			// Detect SSH transport failure directly. No external destination is probed.
			transportErr := make(chan error, 1)
			go func(cli *ssh.Client, done <-chan struct{}) {
				t := time.NewTicker(20 * time.Second)
				defer t.Stop()
				for {
					select {
					case <-done:
						return
					case <-t.C:
						if time.Now().Unix()-lastTraffic.Load() < 18 {
							continue
						}
						result := make(chan error, 1)
						go func() {
							_, _, err := cli.SendRequest("keepalive@openssh.com", true, nil)
							result <- err
						}()
						select {
						case err := <-result:
							if err != nil {
								select {
								case transportErr <- err:
								default:
								}
								return
							}
						case <-time.After(10 * time.Second):
							select {
							case transportErr <- fmt.Errorf("SSH keepalive timed out"):
							default:
							}
							return
						case <-done:
							return
						}
					}
				}
			}(sshCli, kaDone)

			watchTicker := time.NewTicker(time.Second)
		Watchdog:
			for {
				select {
				case <-stopCh:
					watchTicker.Stop()
					close(kaDone)
					cleanupTunnel()
					state.mu.Lock()
					state.Running = false
					state.Status = "STOPPED"
					state.mu.Unlock()
					addLog("Tunnel stopped by user.")
					return
				case <-rotateCh:
					addLog("Manual rotation triggered.")
					break Watchdog
				case err := <-transportErr:
					addLog("SSH transport failed; moving to next configuration: " + err.Error())
					break Watchdog
				case <-watchTicker.C:
					state.mu.RLock()
					currentFolder := state.folder
					state.mu.RUnlock()
					if currentFolder != nil && isFolderExpired(currentFolder.ExpiresAt, time.Now()) {
						addLog("Subscription expired while connected.")
						break Watchdog
					}
				}
			}
			watchTicker.Stop()
			close(kaDone)
			cleanupTunnel()
			idx++
		}
	}()
}

func stopEngine() {
	state.mu.Lock()
	if state.Running && state.stopChan != nil {
		close(state.stopChan)
		state.stopChan = nil
	}
	state.mu.Unlock()
}

func stopEngineAndWait() {
	state.mu.Lock()
	var done <-chan struct{}
	if state.Running && state.stopChan != nil {
		close(state.stopChan)
		state.stopChan = nil
		done = state.engineDone
	} else if state.engineDone != nil {
		done = state.engineDone
	}
	state.mu.Unlock()
	if done != nil { <-done }
}

func setupAPI() {
	http.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		state.mu.RLock()
		defer state.mu.RUnlock()

		sig := readCellularSignal()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			*DaemonState
			SignalAvailable bool   `json:"signal_available"`
			SignalSource    string `json:"signal_source"`
			SignalBars      *int   `json:"signal_bars,omitempty"`
			SignalDbm       *int   `json:"signal_dbm,omitempty"`
			NetworkType     string `json:"network_type,omitempty"`
			Carrier         string `json:"carrier,omitempty"`
		}{
			DaemonState:     state,
			SignalAvailable: sig.Available,
			SignalSource:    sig.Source,
			SignalBars:      sig.Bars,
			SignalDbm:       sig.Dbm,
			NetworkType:     sig.NetworkType,
			Carrier:         sig.Carrier,
		})
	})

	http.HandleFunc("/api/upload", func(w http.ResponseWriter, r *http.Request) {
		folderInstallMu.Lock()
		defer folderInstallMu.Unlock()
		defer r.Body.Close()
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		if len(body) > 1<<20 {
			http.Error(w, "folder file exceeds 1 MiB", http.StatusRequestEntityTooLarge)
			return
		}
		trimmed := bytes.TrimSpace(body)
		folder, err := decryptFolder(string(trimmed))
		if err != nil {
			http.Error(w, "invalid or incompatible folder file: "+err.Error(), http.StatusBadRequest)
			return
		}

		state.mu.RLock()
		wasRunning := state.Running
		state.mu.RUnlock()
		stopEngineAndWait()
		if err := writeFolderAtomically(folderPath, trimmed); err != nil {
			if wasRunning {
				startEngine()
			}
			http.Error(w, "could not install folder: "+err.Error(), http.StatusInternalServerError)
			return
		}

		state.mu.Lock()
		state.folder = folder
		state.FolderName = folder.FolderName
		state.ExpiresAt = folder.ExpiresAt
		state.TotalConfigs = len(folder.Profiles)
		state.ActiveIndex = 0
		state.ActiveName = ""
		state.Status = "STOPPED"
		state.mu.Unlock()

		addLog("New config folder installed: " + folder.FolderName)
		if folder.AutoStart { startEngine() }
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	})

	http.HandleFunc("/api/control", func(w http.ResponseWriter, r *http.Request) {
		// Serialize start/stop/rotate with folder installation so an old engine
		// cannot be started between the upload's stop and package replacement.
		folderInstallMu.Lock()
		defer folderInstallMu.Unlock()
		action := r.URL.Query().Get("action")
		switch action {
		case "start":
			startEngine()
		case "stop":
			stopEngine()
		case "rotate":
			state.mu.RLock()
			if state.Running && state.rotateChan != nil {
				select {
				case state.rotateChan <- struct{}{}:
				default:
				}
			}
			state.mu.RUnlock()
		}
		w.Write([]byte(`{"ok":true}`))
	})

	http.HandleFunc("/api/logs/clear", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		clearLogs()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})
}

type CellSignal struct {
	Available   bool   `json:"signal_available"`
	Source      string `json:"signal_source"`
	Bars        *int   `json:"signal_bars,omitempty"`
	Dbm         *int   `json:"signal_dbm,omitempty"`
	NetworkType string `json:"network_type,omitempty"`
	Carrier     string `json:"carrier,omitempty"`
}

func readCellularSignal() CellSignal {
	out, err := exec.Command("uqmi", "-d", "/dev/cdc-wdm0", "--get-signal-info").Output()
	if err != nil {
		return CellSignal{Source: "unavailable"}
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(out, &raw); err != nil {
		return CellSignal{Source: "qmi"}
	}

	netType := ""
	if t, ok := raw["type"].(string); ok && t != "" {
		netType = strings.ToUpper(t)
	}

	var dbm int
	hasDbm := false
	if rsrp, ok := raw["rsrp"].(float64); ok {
		dbm, hasDbm = int(rsrp), true
	} else if rssi, ok := raw["rssi"].(float64); ok {
		dbm, hasDbm = int(rssi), true
	}
	if !hasDbm {
		return CellSignal{Source: "qmi", NetworkType: netType}
	}

	bars := 1
	switch {
	case dbm >= -85:
		bars = 4
	case dbm >= -95:
		bars = 3
	case dbm >= -105:
		bars = 2
	case dbm <= -115:
		bars = 0
	}
	return CellSignal{
		Available:   true,
		Source:      "qmi",
		Bars:        &bars,
		Dbm:         &dbm,
		NetworkType: netType,
	}
}

func main() {
	os.MkdirAll("/etc/myvpn", 0700)
	setupAPI()
	if err := loadSavedFolder(); err == nil {
		addLog("Loaded saved folder: " + state.FolderName)
		state.mu.RLock()
		autoStart := state.folder != nil && state.folder.AutoStart
		state.mu.RUnlock()
		if autoStart {
			startEngine()
		} else {
			state.mu.Lock()
			state.Status = "STOPPED"
			state.mu.Unlock()
			addLog("Saved folder is installed with auto_start disabled.")
		}
	} else {
		addLog("Waiting for config folder upload...")
	}
	addLog("API listening on " + apiListenAddr)
	http.ListenAndServe(apiListenAddr, nil)
}
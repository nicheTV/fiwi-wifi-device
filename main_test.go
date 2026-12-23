package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func validTestFolder() *ConfigFolder {
	return &ConfigFolder{
		FolderName: "FiWi-Test", ExpiresAt: 0, AutoStart: true,
		Profiles: []ServerProfile{{
			Name: "Node 1", ProxyHost: "proxy.example.com", ProxyPort: 80,
			ConnectionMethod: "http_upgrade", Payload: "GET / HTTP/1.1\\r\\n\\r\\n",
			SSHHost: "ssh.example.com", SSHPort: 22, SSHUser: "test-user", SSHPass: "test-pass",
		}},
	}
}

func TestEffectiveConnectionMethodBackwardCompatibility(t *testing.T) {
	tests := []struct { name string; profile ServerProfile; want string }{
		{"legacy plain profile", ServerProfile{}, "http_upgrade"},
		{"legacy TLS profile", ServerProfile{UseTLS: true}, "tls_http_upgrade"},
		{"explicit TLS upgrade", ServerProfile{ConnectionMethod: "tls_http_upgrade"}, "tls_http_upgrade"},
		{"explicit method wins", ServerProfile{ConnectionMethod: "tls_direct", UseTLS: false}, "tls_direct"},
	}
	for _, tt := range tests { t.Run(tt.name, func(t *testing.T) {
		if got := effectiveConnectionMethod(tt.profile); got != tt.want { t.Fatalf("got %q, want %q", got, tt.want) }
	}) }
}

func TestSupportedConnectionMethods(t *testing.T) {
	for _, method := range []string{"http_upgrade", "tls_http_upgrade", "tls_direct"} {
		if !isSupportedConnectionMethod(method) { t.Errorf("expected %q supported", method) }
	}
	for _, method := range []string{"", "http_connect", "unknown"} {
		if isSupportedConnectionMethod(method) { t.Errorf("expected %q rejected", method) }
	}
}

func TestValidateFolder(t *testing.T) {
	if err := validateFolder(validTestFolder()); err != nil { t.Fatalf("valid folder rejected: %v", err) }
	tests := []struct { name string; edit func(*ConfigFolder) }{
		{"missing folder name", func(f *ConfigFolder) { f.FolderName = "  " }},
		{"negative expiry", func(f *ConfigFolder) { f.ExpiresAt = -1 }},
		{"no profiles", func(f *ConfigFolder) { f.Profiles = nil }},
		{"too many profiles", func(f *ConfigFolder) { f.Profiles = make([]ServerProfile, 65); for i := range f.Profiles { f.Profiles[i] = validTestFolder().Profiles[0] } }},
		{"missing proxy host", func(f *ConfigFolder) { f.Profiles[0].ProxyHost = "" }},
		{"invalid proxy port", func(f *ConfigFolder) { f.Profiles[0].ProxyPort = 65536 }},
		{"missing ssh host", func(f *ConfigFolder) { f.Profiles[0].SSHHost = "" }},
		{"invalid ssh port", func(f *ConfigFolder) { f.Profiles[0].SSHPort = 0 }},
		{"missing ssh password", func(f *ConfigFolder) { f.Profiles[0].SSHPass = "" }},
		{"unsupported method", func(f *ConfigFolder) { f.Profiles[0].ConnectionMethod = "unknown" }},
		{"missing upgrade payload", func(f *ConfigFolder) { f.Profiles[0].Payload = "" }},
	}
	for _, tt := range tests { t.Run(tt.name, func(t *testing.T) {
		folder := validTestFolder(); tt.edit(folder)
		if err := validateFolder(folder); err == nil { t.Fatal("invalid folder unexpectedly passed validation") }
	}) }
	direct := validTestFolder(); direct.Profiles[0].ConnectionMethod = "tls_direct"; direct.Profiles[0].Payload = ""
	if err := validateFolder(direct); err != nil { t.Fatalf("tls_direct should not require payload: %v", err) }
}

func TestDecryptFolderUsesFlutterCombinedNonceCiphertextTagLayout(t *testing.T) {
	folder := validTestFolder()
	plain, err := json.Marshal(folder); if err != nil { t.Fatal(err) }
	block, err := aes.NewCipher(folderKey); if err != nil { t.Fatal(err) }
	gcm, err := cipher.NewGCM(block); if err != nil { t.Fatal(err) }
	nonce := []byte("123456789012")
	combined := append(append([]byte{}, nonce...), gcm.Seal(nil, nonce, plain, nil)...)
	got, err := decryptFolder(base64.StdEncoding.EncodeToString(combined))
	if err != nil { t.Fatalf("Flutter-compatible AES-GCM package rejected: %v", err) }
	if got.FolderName != folder.FolderName || len(got.Profiles) != 1 || got.Profiles[0].SSHUser != folder.Profiles[0].SSHUser { t.Fatalf("decrypted folder mismatch: %#v", got) }
}

func TestFlutterAESGCMFixtureDecryptsInGoDaemon(t *testing.T) {
	const fixture = "AAECAwQFBgcICQoLbOewT9pJBqDOa5O+Tu5k7XcOTumzjCO+1aOvzrh1ecKj7wfJ9m23PyD9w+vhfr2u4zwBff60qgTdJaf9ycqbzB24sf+LR6AJkry1DP6aVRprgHk+JQaQZ0njXxZ/evPxoZUf4nhJCagrfLXrrk1lM3BdwBiw7M/kcgaXBnpnyn2uhzVfsBPkW5HTWsQios0qAo4+WM6UYKz5Wv44pD/Cx5Flmf/HU7sfK6nxefgxPvYgnsb30mK/Gu9c6hwIYqNPdRcw9dXB0Jh6rn0Nr3rOMZOAMfwaYC331IeW8nGVv/zMr1eDutaitaq5BoEU8gEIZO+5uHQcq+kkHQ7qGwh9IIUZvcvdQbtLYgsj2nMvlToEnAK1wnGp3Uo2Lj5YudFQYQL8MMZr5W86VJGWlQLFVpqbX6qd+mqJ4E2xLnEuvPNUEURHKW1gNoy4J/vF9AhntR68ssEqeMME"
	folder, err := decryptFolder(fixture)
	if err != nil { t.Fatalf("Go daemon could not decrypt Flutter fixture: %v", err) }
	if folder.FolderName != "FiWi-Test" || folder.AutoStart || len(folder.Profiles) != 1 {
		t.Fatalf("unexpected decoded fixture: %#v", folder)
	}
	if folder.Profiles[0].SSHUser != "test-user" || folder.Profiles[0].ProxyPort != 80 {
		t.Fatalf("fixture profile mismatch: %#v", folder.Profiles[0])
	}
}

func TestLegacyFolderWithoutAutoStartDefaultsToTrue(t *testing.T) {
	folder := validTestFolder()
	plain, err := json.Marshal(folder)
	if err != nil { t.Fatal(err) }
	var payload map[string]any
	if err := json.Unmarshal(plain, &payload); err != nil { t.Fatal(err) }
	delete(payload, "auto_start")
	plain, err = json.Marshal(payload)
	if err != nil { t.Fatal(err) }

	block, err := aes.NewCipher(folderKey)
	if err != nil { t.Fatal(err) }
	gcm, err := cipher.NewGCM(block)
	if err != nil { t.Fatal(err) }
	nonce := []byte("abcdefghijkl")
	combined := append(append([]byte{}, nonce...), gcm.Seal(nil, nonce, plain, nil)...)
	decoded, err := decryptFolder(base64.StdEncoding.EncodeToString(combined))
	if err != nil { t.Fatalf("legacy folder rejected: %v", err) }
	if !decoded.AutoStart { t.Fatal("legacy folder without auto_start must retain automatic startup") }
}

func TestWriteFolderAtomicallyReplacesCompleteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "active.folder")
	if err := os.WriteFile(path, []byte("old-package"), 0600); err != nil { t.Fatal(err) }
	if err := writeFolderAtomically(path, []byte("new-package")); err != nil { t.Fatalf("atomic write failed: %v", err) }
	got, err := os.ReadFile(path); if err != nil { t.Fatal(err) }
	if string(got) != "new-package" { t.Fatalf("got %q, want new-package", got) }
	info, err := os.Stat(path); if err != nil { t.Fatal(err) }
	if info.Mode().Perm() != 0600 { t.Fatalf("permissions = %o, want 600", info.Mode().Perm()) }
}

func TestIsFolderExpired(t *testing.T) {
	expiry := int64(2000000000)
	tests := []struct {
		name      string
		expiresAt int64
		now       time.Time
		want      bool
	}{
		{name: "no expiry", expiresAt: 0, now: time.Unix(expiry, 0), want: false},
		{name: "before expiry", expiresAt: expiry, now: time.Unix(expiry-1, 0), want: false},
		{name: "at expiry", expiresAt: expiry, now: time.Unix(expiry, 0), want: true},
		{name: "after expiry", expiresAt: expiry, now: time.Unix(expiry+1, 0), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isFolderExpired(tt.expiresAt, tt.now); got != tt.want {
				t.Fatalf("isFolderExpired(%d, %v) = %v, want %v", tt.expiresAt, tt.now, got, tt.want)
			}
		})
	}
}

func TestClearLogs(t *testing.T) {
	clearLogs()
	addLog("entry 1")
	addLog("entry 2")
	clearLogs()
	state.mu.RLock()
	got := len(state.Logs)
	state.mu.RUnlock()
	if got != 0 {
		t.Fatalf("expected 0 logs after clearLogs(), got %d", got)
	}
}

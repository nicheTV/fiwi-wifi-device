package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

var folderKey = []byte("MyVpnSecretKey2026JamaicaOpenWrt")

type ServerProfile struct {
	Name      string `json:"name"`
	ProxyHost string `json:"proxy_host"`
	ProxyPort int    `json:"proxy_port"`
	UseTLS    bool   `json:"use_tls"`
	SNI       string `json:"sni"`
	Payload   string `json:"payload"`
	SSHHost   string `json:"ssh_host"`
	SSHPort   int    `json:"ssh_port"`
	SSHUser   string `json:"ssh_user"`
	SSHPass   string `json:"ssh_pass"`
}

type ConfigFolder struct {
	FolderName string          `json:"folder_name"`
	ExpiresAt  int64           `json:"expires_at"`
	AutoStart  bool            `json:"auto_start"`
	Profiles   []ServerProfile `json:"profiles"`
}

func main() {
	folder := ConfigFolder{
		FolderName: "Flow-Jamaica-Test",
		ExpiresAt:  0, // 0 = never expires
		AutoStart:  true,
		Profiles: []ServerProfile{
			{
				Name:      "Server 1",
				ProxyHost: "proxy.example.com", // Replace with your CDN/Proxy IP or domain
				ProxyPort: 80,                // Replace with 80, 8880, 443, etc.
				UseTLS:    false,
				SNI:       "",
				Payload:   "GET / HTTP/1.1[crlf]Host: [host][crlf]Host: facebook.com[crlf]Service: SSH[crlf]ModeX: Bypass[crlf]Upgrade: websocket[crlf][crlf]",
				SSHHost:   "ssh.example.com", // Replace with your SSH host
				SSHPort:   1194,                     // Replace with your SSH port
				SSHUser:   "YOUR_SSH_USER",               // Replace with your SSH user
				SSHPass:   "YOUR_SSH_PASS",               // Replace with your SSH pass
			},
		},
	}

	plain, _ := json.Marshal(folder)
	block, _ := aes.NewCipher(folderKey)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	io.ReadFull(rand.Reader, nonce)

	sealed := gcm.Seal(nonce, nonce, plain, nil)
	encoded := base64.StdEncoding.EncodeToString(sealed)
	os.WriteFile("test.folder", []byte(encoded), 0644)
	fmt.Println("Created test.folder successfully!")
}

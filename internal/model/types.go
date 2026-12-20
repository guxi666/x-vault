package model

import "time"

// PanelSettings holds security, listener, and certificate settings for the panel itself.
type PanelSettings struct {
	ListenAddr       string `json:"listen_addr"`        // Default "127.0.0.1" (SSH tunnel mode) or "0.0.0.0"
	Port             int    `json:"port"`               // Random high port on init
	BasePath         string `json:"base_path"`          // Secret URL prefix, e.g. "/p/a1b2c3d4e5f6"
	ServerHost       string `json:"server_host"`        // Public IP or domain used when generating client share links
	Username         string `json:"username"`           // Admin username
	PasswordHash     string `json:"password_hash"`      // bcrypt hash
	SessionSecret    string `json:"session_secret"`     // Hex-encoded 32-byte HMAC key
	TOTPEnabled      bool   `json:"totp_enabled"`       // 2FA toggle
	TOTPSecret       string `json:"totp_secret"`        // Base32 RFC 6238 secret
	SubEnabled       bool   `json:"sub_enabled"`        // Universal subscription endpoint toggle
	SubToken         string `json:"sub_token"`          // Secret subscription token
	TLSMode          string `json:"tls_mode"`           // "off", "autocert", "custom"
	TLSDomain        string `json:"tls_domain"`         // Domain for automatic Let's Encrypt ACME
	TLSCertFile      string `json:"tls_cert_file"`      // Custom cert path
	TLSKeyFile       string `json:"tls_key_file"`       // Custom key path
	PrivacyNoLog     bool   `json:"privacy_no_log"`     // Disable Xray access logs (true by default)
	XrayBinPath      string `json:"xray_bin_path"`      // Path to xray binary
	XrayConfigPath   string `json:"xray_config_path"`   // Path to generated xray config.json
	XrayLogLevel     string `json:"xray_log_level"`     // "none", "error", "warning"
	Theme            string `json:"theme"`              // "system", "light", "dark"
	UpdatedAt        time.Time `json:"updated_at"`
}

// Client represents a single device or user credential inside an inbound.
type Client struct {
	ID         string    `json:"id"`          // UUID (VLESS/VMess) or Password (Trojan/SS)
	Email      string    `json:"email"`       // Device/user label, e.g. "iPhone-16", "MacBook"
	Flow       string    `json:"flow"`        // e.g. "xtls-rprx-vision" for VLESS-REALITY
	Enabled    bool      `json:"enabled"`
	LimitGB    float64   `json:"limit_gb"`    // 0 = unlimited
	UsedBytes  int64     `json:"used_bytes"`
	ExpiryTime int64     `json:"expiry_time"` // Unix timestamp in seconds; 0 = never
	CreatedAt  time.Time `json:"created_at"`
}

// RealityConfig stores Xray VLESS-REALITY parameters.
type RealityConfig struct {
	Dest        string   `json:"dest"`         // e.g. "www.microsoft.com:443"
	ServerNames []string `json:"server_names"` // e.g. ["www.microsoft.com"]
	PrivateKey  string   `json:"private_key"`  // X25519 private key (RawURLEncoding)
	PublicKey   string   `json:"public_key"`   // X25519 public key (RawURLEncoding)
	ShortIDs    []string `json:"short_ids"`    // Hex short IDs, e.g. ["6ba85179e30d4fc2"]
	Fingerprint string   `json:"fingerprint"`  // uTLS fingerprint, e.g. "chrome"
}

// Inbound represents a single proxy listener configured in Xray-core.
type Inbound struct {
	ID          string        `json:"id"`
	Tag         string        `json:"tag"`
	Remark      string        `json:"remark"`
	Enabled     bool          `json:"enabled"`
	Listen      string        `json:"listen"`   // Usually "0.0.0.0"
	Port        int           `json:"port"`
	Protocol    string        `json:"protocol"` // "vless", "vmess", "trojan", "shadowsocks", "socks", "http"
	Network     string        `json:"network"`  // "tcp", "ws", "grpc", "xhttp"
	Security    string        `json:"security"` // "reality", "tls", "none"
	WSPath      string        `json:"ws_path,omitempty"`
	WSHost      string        `json:"ws_host,omitempty"`
	GRPCService string        `json:"grpc_service,omitempty"`
	SSMethod    string        `json:"ss_method,omitempty"` // e.g. "2022-blake3-aes-128-gcm" or "aes-256-gcm"
	SSPassword  string        `json:"ss_password,omitempty"`
	SNI         string        `json:"sni,omitempty"`
	CertFile    string        `json:"cert_file,omitempty"`
	KeyFile     string        `json:"key_file,omitempty"`
	Reality     RealityConfig `json:"reality,omitempty"`
	Clients     []Client      `json:"clients"`
	Sniffing    bool          `json:"sniffing"`
	CreatedAt   time.Time     `json:"created_at"`
	UpdatedAt   time.Time     `json:"updated_at"`
}

// State is the complete persisted application state.
type State struct {
	Version  int           `json:"version"`
	Settings PanelSettings `json:"settings"`
	Inbounds []Inbound     `json:"inbounds"`
}

// SystemStatus summarizes runtime health for the dashboard.
type SystemStatus struct {
	PanelVersion   string  `json:"panel_version"`
	XrayRunning    bool    `json:"xray_running"`
	XrayVersion    string  `json:"xray_version"`
	XrayPID        int     `json:"xray_pid"`
	OS             string  `json:"os"`
	Arch           string  `json:"arch"`
	NumCPU         int     `json:"num_cpu"`
	UptimeSeconds  int64   `json:"uptime_seconds"`
	MemAllocMB     float64 `json:"mem_alloc_mb"`
	SysMemTotalMB  float64 `json:"sys_mem_total_mb"`
	SysMemUsedMB   float64 `json:"sys_mem_used_mb"`
	SysMemPercent  float64 `json:"sys_mem_percent"`
	LoadAvg        string  `json:"load_avg"`
	TotalInbounds  int     `json:"total_inbounds"`
	ActiveInbounds int     `json:"active_inbounds"`
	TotalClients   int     `json:"total_clients"`
	ListenMode     string  `json:"listen_mode"`
	TLSMode        string  `json:"tls_mode"`
	TOTPEnabled    bool    `json:"totp_enabled"`
	PrivacyNoLog   bool    `json:"privacy_no_log"`
}

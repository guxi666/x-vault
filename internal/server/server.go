package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/guxi666/x-vault/internal/model"
	"github.com/guxi666/x-vault/internal/security"
	"github.com/guxi666/x-vault/internal/server/web"
	"github.com/guxi666/x-vault/internal/store"
	"github.com/guxi666/x-vault/internal/xray"
)

const (
	Version           = "1.0.4"
	sessionCookieName = "xvault_session"
	sessionTTL        = 24 * time.Hour
)

// Server exposes the stealth panel UI, authenticated REST API, and subscription endpoint.
type Server struct {
	store     *store.Store
	xrayMgr   *xray.Manager
	limiter   *security.LoginLimiter
	dataDir   string
	staticFS  fs.FS
	httpSrv   *http.Server
	acmeSrv   *http.Server
}

// New constructs a Server bound to store and xray manager.
func New(st *store.Store, xm *xray.Manager, dataDir string) (*Server, error) {
	sub, err := fs.Sub(web.StaticFiles, "static")
	if err != nil {
		return nil, err
	}
	return &Server{
		store:    st,
		xrayMgr:  xm,
		limiter:  security.NewLoginLimiter(5, 15*time.Minute),
		dataDir:  dataDir,
		staticFS: sub,
	}, nil
}

// Handler returns the root HTTP handler (useful for tests and HTTP server).
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.route)
}

// ListenAndServe starts the panel HTTP or Auto-HTTPS server according to settings.
func (s *Server) ListenAndServe() error {
	cfg := s.store.GetSettings()
	listen := cfg.ListenAddr
	if listen == "" {
		listen = "127.0.0.1"
	}
	addr := fmt.Sprintf("%s:%d", listen, cfg.Port)

	s.httpSrv = &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	switch cfg.TLSMode {
	case "autocert":
		if cfg.TLSDomain == "" {
			return errors.New("tls_mode is autocert but tls_domain is empty")
		}
		certDir := filepath.Join(s.dataDir, "certs")
		mgr := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(certDir),
			HostPolicy: autocert.HostWhitelist(cfg.TLSDomain),
		}
		// Start HTTP-01 challenge listener on :80 for automatic Let's Encrypt issuance/renewal.
		s.acmeSrv = &http.Server{
			Addr:              ":80",
			Handler:           mgr.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			_ = s.acmeSrv.ListenAndServe()
		}()
		s.httpSrv.TLSConfig = &tls.Config{
			GetCertificate: mgr.GetCertificate,
			MinVersion:     tls.VersionTLS12,
		}
		return s.httpSrv.ListenAndServeTLS("", "")

	case "custom":
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return errors.New("tls_mode is custom but cert/key paths are empty")
		}
		s.httpSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		return s.httpSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)

	default:
		return s.httpSrv.ListenAndServe()
	}
}

// Shutdown gracefully stops HTTP and ACME servers.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.acmeSrv != nil {
		_ = s.acmeSrv.Shutdown(ctx)
	}
	if s.httpSrv != nil {
		return s.httpSrv.Shutdown(ctx)
	}
	return nil
}

func (s *Server) applySecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; base-uri 'self'; frame-ancestors 'none'")
}

func normalizeBasePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	s.applySecurityHeaders(w)
	cfg := s.store.GetSettings()

	// 1. Secret universal subscription endpoint: /sub/<token>
	if cfg.SubEnabled && cfg.SubToken != "" && strings.HasPrefix(r.URL.Path, "/sub/") {
		token := strings.TrimPrefix(r.URL.Path, "/sub/")
		if r.Method == http.MethodGet && subtle.ConstantTimeCompare([]byte(token), []byte(cfg.SubToken)) == 1 {
			s.handleSubscription(w, r, cfg)
			return
		}
		http.NotFound(w, r)
		return
	}

	// 2. Stealth secret base-path check: everything outside base_path returns plain 404.
	base := normalizeBasePath(cfg.BasePath)
	var rel string
	if base == "/" {
		rel = r.URL.Path
	} else {
		if r.URL.Path == base {
			http.Redirect(w, r, base+"/", http.StatusTemporaryRedirect)
			return
		}
		if !strings.HasPrefix(r.URL.Path, base+"/") {
			http.NotFound(w, r)
			return
		}
		rel = strings.TrimPrefix(r.URL.Path, base)
	}

	// 3. API routes under <base>/api/...
	if strings.HasPrefix(rel, "/api/") {
		s.routeAPI(w, r, strings.TrimPrefix(rel, "/api"), cfg)
		return
	}

	// 4. Static embedded Web UI assets
	s.serveStatic(w, r, rel)
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request, rel string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clean := strings.TrimPrefix(rel, "/")
	if clean == "" {
		clean = "index.html"
	}
	if _, err := fs.Stat(s.staticFS, clean); err != nil {
		clean = "index.html"
	}
	f, err := s.staticFS.Open(clean)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		http.Error(w, "read error", http.StatusInternalServerError)
		return
	}
	switch filepath.Ext(clean) {
	case ".html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
	case ".js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
	}
	_, _ = w.Write(data)
}

func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request, cfg model.PanelSettings) {
	host := cfg.ServerHost
	if host == "" {
		h, _, err := net.SplitHostPort(r.Host)
		if err == nil && h != "" {
			host = h
		} else {
			host = r.Host
		}
	}
	body := xray.BuildSubscription(s.store.ListInbounds(), host)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Profile-Update-Interval", "24")
	_, _ = w.Write([]byte(body))
}

func (s *Server) routeAPI(w http.ResponseWriter, r *http.Request, apiPath string, cfg model.PanelSettings) {
	// Unauthenticated auth endpoints
	switch {
	case apiPath == "/auth/me" && r.Method == http.MethodGet:
		user, ok := s.currentUser(r, cfg)
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": ok,
			"username":      user,
			"totp_enabled":  cfg.TOTPEnabled,
			"version":       Version,
		})
		return
	case apiPath == "/auth/login" && r.Method == http.MethodPost:
		s.handleLogin(w, r, cfg)
		return
	case apiPath == "/auth/logout" && r.Method == http.MethodPost:
		s.clearSessionCookie(w, cfg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	// All remaining API endpoints require a valid session cookie
	if _, ok := s.currentUser(r, cfg); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	switch {
	case apiPath == "/status" && r.Method == http.MethodGet:
		s.handleStatus(w, cfg)
	case apiPath == "/inbounds" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"inbounds": s.store.ListInbounds()})
	case apiPath == "/inbounds" && r.Method == http.MethodPost:
		s.handleCreateInbound(w, r)
	case apiPath == "/inbounds/reality-keys" && r.Method == http.MethodPost:
		s.handleGenRealityKeys(w)
	case strings.HasPrefix(apiPath, "/inbounds/"):
		s.handleInboundItem(w, r, strings.TrimPrefix(apiPath, "/inbounds/"), cfg)
	case apiPath == "/xray/restart" && r.Method == http.MethodPost:
		if err := s.xrayMgr.Apply(s.store.GetState()); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case apiPath == "/xray/config" && r.Method == http.MethodGet:
		raw, err := xray.BuildConfig(s.store.GetState())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"config": string(raw)})
	case apiPath == "/settings" && r.Method == http.MethodGet:
		s.handleGetSettings(w, cfg)
	case apiPath == "/settings" && r.Method == http.MethodPut:
		s.handleUpdateSettings(w, r)
	case apiPath == "/settings/password" && r.Method == http.MethodPost:
		s.handleChangePassword(w, r)
	case apiPath == "/settings/rotate-sub" && r.Method == http.MethodPost:
		s.handleRotateSub(w)
	case apiPath == "/settings/2fa/setup" && r.Method == http.MethodPost:
		s.handle2FASetup(w, cfg)
	case apiPath == "/settings/2fa/enable" && r.Method == http.MethodPost:
		s.handle2FAEnable(w, r)
	case apiPath == "/settings/2fa/disable" && r.Method == http.MethodPost:
		s.handle2FADisable(w, r)
	default:
		writeError(w, http.StatusNotFound, "endpoint not found")
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) currentUser(r *http.Request, cfg model.PanelSettings) (string, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	return security.VerifySession(cfg.SessionSecret, c.Value)
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, cfg model.PanelSettings, token string) {
	secure := r.TLS != nil || cfg.TLSMode != "off"
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     normalizeBasePath(cfg.BasePath),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, cfg model.PanelSettings) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     normalizeBasePath(cfg.BasePath),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, cfg model.PanelSettings) {
	ip := clientIP(r)
	if blocked, remain := s.limiter.IsBlocked(ip); blocked {
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("登录尝试过多，请 %d 分钟后再试", int(remain.Minutes())+1))
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	userMatch := subtle.ConstantTimeCompare([]byte(req.Username), []byte(cfg.Username)) == 1
	pwdMatch := security.VerifyPassword(cfg.PasswordHash, req.Password)
	if !userMatch || !pwdMatch {
		locked, rem := s.limiter.RecordFailure(ip)
		if locked {
			writeError(w, http.StatusTooManyRequests, "连续失败过多，当前 IP 已被临时锁定 15 分钟")
			return
		}
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("用户名或密码错误（剩余尝试次数：%d）", rem))
		return
	}

	if cfg.TOTPEnabled {
		if req.TOTPCode == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":        "请输入 6 位动态验证码（2FA）",
				"require_totp": true,
			})
			return
		}
		if !security.VerifyTOTPCode(cfg.TOTPSecret, req.TOTPCode, time.Now()) {
			s.limiter.RecordFailure(ip)
			writeError(w, http.StatusUnauthorized, "2FA 动态验证码错误")
			return
		}
	}

	s.limiter.Reset(ip)
	token, err := security.SignSession(cfg.SessionSecret, cfg.Username, sessionTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setSessionCookie(w, r, cfg, token)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": cfg.Username})
}

func (s *Server) handleStatus(w http.ResponseWriter, cfg model.PanelSettings) {
	running, pid, ver, lastErr := s.xrayMgr.Status(cfg.XrayBinPath)
	hm := collectHostMetrics()
	inbounds := s.store.ListInbounds()
	activeCount := 0
	clientCount := 0
	for _, in := range inbounds {
		if in.Enabled {
			activeCount++
		}
		clientCount += len(in.Clients)
	}
	listenMode := "local-ssh"
	if cfg.ListenAddr != "127.0.0.1" && cfg.ListenAddr != "localhost" && cfg.ListenAddr != "::1" {
		listenMode = "public"
	}
	status := model.SystemStatus{
		PanelVersion:   Version,
		XrayRunning:    running,
		XrayVersion:    ver,
		XrayPID:        pid,
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		NumCPU:         runtime.NumCPU(),
		UptimeSeconds:  hm.UptimeSeconds,
		MemAllocMB:     hm.MemAllocMB,
		SysMemTotalMB:  hm.SysMemTotalMB,
		SysMemUsedMB:   hm.SysMemUsedMB,
		SysMemPercent:  hm.SysMemPercent,
		LoadAvg:        hm.LoadAvg,
		TotalInbounds:  len(inbounds),
		ActiveInbounds: activeCount,
		TotalClients:   clientCount,
		ListenMode:     listenMode,
		TLSMode:        cfg.TLSMode,
		TOTPEnabled:    cfg.TOTPEnabled,
		PrivacyNoLog:   cfg.PrivacyNoLog,
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   status,
		"last_err": lastErr,
	})
}

func (s *Server) handleGenRealityKeys(w http.ResponseWriter) {
	priv, pub, err := security.GenerateRealityKeyPair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sid, _ := security.RandomHex(8)
	uuid, _ := security.GenerateUUID()
	ssKey16, _ := security.GenerateSS2022Key(16)
	writeJSON(w, http.StatusOK, map[string]any{
		"private_key": priv,
		"public_key":  pub,
		"short_id":    sid,
		"uuid":        uuid,
		"ss_key":      ssKey16,
	})
}

func (s *Server) autoTLSDefaults(cfg model.PanelSettings) (sni, certFile, keyFile string) {
	switch cfg.TLSMode {
	case "autocert":
		if cfg.TLSDomain != "" {
			p := filepath.Join(s.dataDir, "certs", cfg.TLSDomain)
			return cfg.TLSDomain, p, p
		}
	case "custom":
		if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
			sni = cfg.TLSDomain
			if sni == "" {
				sni = cfg.ServerHost
			}
			return sni, cfg.TLSCertFile, cfg.TLSKeyFile
		}
	}
	return "", "", ""
}

func (s *Server) fillInboundDefaults(in *model.Inbound, cfg model.PanelSettings) error {
	if in.Protocol == "" {
		in.Protocol = "vless"
	}
	in.Protocol = strings.ToLower(in.Protocol)
	if in.Network == "" {
		in.Network = "ws"
	}
	if in.Security == "" {
		if in.Protocol == "vless" || in.Protocol == "trojan" {
			in.Security = "tls"
		} else {
			in.Security = "none"
		}
	}
	if in.Port <= 0 || in.Port > 65535 {
		p, err := security.RandomPort(10000, 50000)
		if err != nil {
			return err
		}
		in.Port = p
	}
	if (in.Network == "ws" || in.Network == "xhttp") && in.WSPath == "" {
		h, _ := security.RandomHex(3)
		in.WSPath = "/ws-" + h
	}
	if in.Security == "tls" {
		autoSNI, autoCert, autoKey := s.autoTLSDefaults(cfg)
		if in.SNI == "" && autoSNI != "" {
			in.SNI = autoSNI
		}
		if in.CertFile == "" && autoCert != "" {
			in.CertFile = autoCert
		}
		if in.KeyFile == "" && autoKey != "" {
			in.KeyFile = autoKey
		}
	}
	if in.Security == "reality" {
		if in.Reality.Dest == "" {
			in.Reality.Dest = "addons.mozilla.org:443"
		}
		if len(in.Reality.ServerNames) == 0 {
			in.Reality.ServerNames = []string{strings.Split(in.Reality.Dest, ":")[0]}
		}
		if in.Reality.PrivateKey == "" || in.Reality.PublicKey == "" {
			priv, pub, err := security.GenerateRealityKeyPair()
			if err != nil {
				return err
			}
			in.Reality.PrivateKey = priv
			in.Reality.PublicKey = pub
		}
		if len(in.Reality.ShortIDs) == 0 {
			sid, err := security.RandomHex(8)
			if err != nil {
				return err
			}
			in.Reality.ShortIDs = []string{sid}
		}
		if in.Reality.Fingerprint == "" {
			in.Reality.Fingerprint = "chrome"
		}
	}
	if in.Protocol == "shadowsocks" {
		if in.SSMethod == "" {
			in.SSMethod = "2022-blake3-aes-128-gcm"
		}
		if in.SSPassword == "" {
			keyLen := 16
			if strings.Contains(in.SSMethod, "256") {
				keyLen = 32
			}
			k, err := security.GenerateSS2022Key(keyLen)
			if err != nil {
				return err
			}
			in.SSPassword = k
		}
	}
	if len(in.Clients) == 0 && (in.Protocol == "vless" || in.Protocol == "vmess" || in.Protocol == "trojan") {
		id, err := security.GenerateUUID()
		if err != nil {
			return err
		}
		flow := ""
		if in.Protocol == "vless" && in.Network == "tcp" && (in.Security == "reality" || in.Security == "tls") {
			flow = "xtls-rprx-vision"
		}
		in.Clients = []model.Client{
			{
				ID:        id,
				Email:     "default",
				Flow:      flow,
				Enabled:   true,
				CreatedAt: time.Now().UTC(),
			},
		}
	}
	for i := range in.Clients {
		if in.Clients[i].ID == "" {
			if in.Protocol == "shadowsocks" {
				k, _ := security.GenerateSS2022Key(16)
				in.Clients[i].ID = k
			} else {
				u, _ := security.GenerateUUID()
				in.Clients[i].ID = u
			}
		}
		if in.Network != "tcp" {
			in.Clients[i].Flow = ""
		}
		if in.Clients[i].CreatedAt.IsZero() {
			in.Clients[i].CreatedAt = time.Now().UTC()
		}
	}
	return nil
}

func (s *Server) handleCreateInbound(w http.ResponseWriter, r *http.Request) {
	var in model.Inbound
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid inbound payload")
		return
	}
	if err := s.fillInboundDefaults(&in, s.store.GetSettings()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	created, err := s.store.AddInbound(in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	applyErr := s.xrayMgr.Apply(s.store.GetState())
	resp := map[string]any{"inbound": created}
	if applyErr != nil {
		resp["xray_warning"] = applyErr.Error()
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleInboundItem(w http.ResponseWriter, r *http.Request, tail string, cfg model.PanelSettings) {
	if strings.HasSuffix(tail, "/links") && r.Method == http.MethodGet {
		id := strings.TrimSuffix(tail, "/links")
		for _, in := range s.store.ListInbounds() {
			if in.ID == id {
				host := cfg.ServerHost
				if host == "" {
					h, _, err := net.SplitHostPort(r.Host)
					if err == nil && h != "" {
						host = h
					} else {
						host = r.Host
					}
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"links": xray.BuildClientLinks(in, host),
				})
				return
			}
		}
		writeError(w, http.StatusNotFound, "inbound not found")
		return
	}

	id := strings.Trim(tail, "/")
	switch r.Method {
	case http.MethodPut:
		var updated model.Inbound
		if err := decodeJSON(r, &updated); err != nil {
			writeError(w, http.StatusBadRequest, "invalid inbound payload")
			return
		}
		if err := s.fillInboundDefaults(&updated, cfg); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		saved, err := s.store.UpdateInbound(id, updated)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		applyErr := s.xrayMgr.Apply(s.store.GetState())
		resp := map[string]any{"inbound": saved}
		if applyErr != nil {
			resp["xray_warning"] = applyErr.Error()
		}
		writeJSON(w, http.StatusOK, resp)

	case http.MethodDelete:
		if err := s.store.DeleteInbound(id); err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		_ = s.xrayMgr.Apply(s.store.GetState())
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleGetSettings(w http.ResponseWriter, cfg model.PanelSettings) {
	autoSNI, autoCert, autoKey := s.autoTLSDefaults(cfg)
	// Never return password hash, session secret, or TOTP secret directly.
	writeJSON(w, http.StatusOK, map[string]any{
		"listen_addr":      cfg.ListenAddr,
		"port":             cfg.Port,
		"base_path":        cfg.BasePath,
		"server_host":      cfg.ServerHost,
		"username":         cfg.Username,
		"totp_enabled":     cfg.TOTPEnabled,
		"sub_enabled":      cfg.SubEnabled,
		"sub_token":        cfg.SubToken,
		"tls_mode":         cfg.TLSMode,
		"tls_domain":       cfg.TLSDomain,
		"tls_cert_file":    cfg.TLSCertFile,
		"tls_key_file":     cfg.TLSKeyFile,
		"auto_sni":         autoSNI,
		"auto_cert_file":   autoCert,
		"auto_key_file":    autoKey,
		"privacy_no_log":   cfg.PrivacyNoLog,
		"xray_log_level":   cfg.XrayLogLevel,
		"theme":            cfg.Theme,
		"restart_required": false,
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ListenAddr   *string `json:"listen_addr"`
		Port         *int    `json:"port"`
		BasePath     *string `json:"base_path"`
		ServerHost   *string `json:"server_host"`
		SubEnabled   *bool   `json:"sub_enabled"`
		TLSMode      *string `json:"tls_mode"`
		TLSDomain    *string `json:"tls_domain"`
		TLSCertFile  *string `json:"tls_cert_file"`
		TLSKeyFile   *string `json:"tls_key_file"`
		PrivacyNoLog *bool   `json:"privacy_no_log"`
		XrayLogLevel *string `json:"xray_log_level"`
		Theme        *string `json:"theme"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid settings payload")
		return
	}

	needPanelRestart := false
	needXrayReload := false

	updated, err := s.store.UpdateSettings(func(c *model.PanelSettings) error {
		if req.ListenAddr != nil && *req.ListenAddr != c.ListenAddr {
			c.ListenAddr = strings.TrimSpace(*req.ListenAddr)
			needPanelRestart = true
		}
		if req.Port != nil && *req.Port != c.Port {
			if *req.Port < 1 || *req.Port > 65535 {
				return errors.New("invalid port range")
			}
			c.Port = *req.Port
			needPanelRestart = true
		}
		if req.BasePath != nil {
			bp := normalizeBasePath(*req.BasePath)
			if bp != c.BasePath {
				c.BasePath = bp
				needPanelRestart = true
			}
		}
		if req.ServerHost != nil {
			c.ServerHost = strings.TrimSpace(*req.ServerHost)
		}
		if req.SubEnabled != nil {
			c.SubEnabled = *req.SubEnabled
		}
		if req.TLSMode != nil && *req.TLSMode != c.TLSMode {
			m := strings.ToLower(strings.TrimSpace(*req.TLSMode))
			if m != "off" && m != "autocert" && m != "custom" {
				return errors.New("tls_mode must be off, autocert, or custom")
			}
			c.TLSMode = m
			needPanelRestart = true
		}
		if req.TLSDomain != nil && *req.TLSDomain != c.TLSDomain {
			c.TLSDomain = strings.TrimSpace(*req.TLSDomain)
			needPanelRestart = true
		}
		if req.TLSCertFile != nil {
			c.TLSCertFile = strings.TrimSpace(*req.TLSCertFile)
		}
		if req.TLSKeyFile != nil {
			c.TLSKeyFile = strings.TrimSpace(*req.TLSKeyFile)
		}
		if req.PrivacyNoLog != nil && *req.PrivacyNoLog != c.PrivacyNoLog {
			c.PrivacyNoLog = *req.PrivacyNoLog
			needXrayReload = true
		}
		if req.XrayLogLevel != nil && *req.XrayLogLevel != c.XrayLogLevel {
			c.XrayLogLevel = strings.TrimSpace(*req.XrayLogLevel)
			needXrayReload = true
		}
		if req.Theme != nil {
			c.Theme = strings.TrimSpace(*req.Theme)
		}
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if needXrayReload {
		_ = s.xrayMgr.Apply(s.store.GetState())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"base_path":        updated.BasePath,
		"restart_required": needPanelRestart,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if len(req.NewPassword) < 10 {
		writeError(w, http.StatusBadRequest, "新密码长度不能少于 10 位")
		return
	}
	_, err := s.store.UpdateSettings(func(c *model.PanelSettings) error {
		if !security.VerifyPassword(c.PasswordHash, req.CurrentPassword) {
			return errors.New("当前密码不正确")
		}
		hash, err := security.HashPassword(req.NewPassword)
		if err != nil {
			return err
		}
		if strings.TrimSpace(req.NewUsername) != "" {
			c.Username = strings.TrimSpace(req.NewUsername)
		}
		c.PasswordHash = hash
		// Rotate session secret so older sessions are immediately invalidated.
		newSecret, err := security.RandomHex(32)
		if err != nil {
			return err
		}
		c.SessionSecret = newSecret
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg := s.store.GetSettings()
	s.clearSessionCookie(w, cfg)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRotateSub(w http.ResponseWriter) {
	updated, err := s.store.UpdateSettings(func(c *model.PanelSettings) error {
		tok, err := security.RandomHex(16)
		if err != nil {
			return err
		}
		c.SubToken = tok
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sub_token": updated.SubToken})
}

func (s *Server) handle2FASetup(w http.ResponseWriter, cfg model.PanelSettings) {
	secret, err := security.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, err = s.store.UpdateSettings(func(c *model.PanelSettings) error {
		c.TOTPSecret = secret
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	uri := security.BuildOTPAuthURI("X-Vault", cfg.Username, secret)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret": secret,
		"uri":    uri,
	})
}

func (s *Server) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	_, err := s.store.UpdateSettings(func(c *model.PanelSettings) error {
		if c.TOTPSecret == "" {
			return errors.New("请先点击生成 2FA 密钥")
		}
		if !security.VerifyTOTPCode(c.TOTPSecret, req.Code, time.Now()) {
			return errors.New("验证码不正确，请确认手机时间已同步")
		}
		c.TOTPEnabled = true
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	_, err := s.store.UpdateSettings(func(c *model.PanelSettings) error {
		if !security.VerifyPassword(c.PasswordHash, req.Password) {
			return errors.New("密码错误")
		}
		c.TOTPEnabled = false
		c.TOTPSecret = ""
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

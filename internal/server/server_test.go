package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/guxi666/x-vault/internal/store"
	"github.com/guxi666/x-vault/internal/xray"
)

func TestStealthPathAuthAndInboundFlow(t *testing.T) {
	dir := t.TempDir()
	st, initRes, err := store.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	xm := xray.NewManager()
	srv, err := New(st, xm, dir)
	if err != nil {
		t.Fatalf("server.New failed: %v", err)
	}
	h := srv.Handler()

	// 1. Stealth check: root path must return 404 (no panel fingerprint).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on root path, got %d", rec.Code)
	}

	base := initRes.Settings.BasePath

	// 2. Secret base path serves UI shell.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base+"/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on secret base path %s/, got %d", base, rec.Code)
	}

	// 3. Unauthenticated API call must return 401.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base+"/api/inbounds", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 before login, got %d", rec.Code)
	}

	// 4. Login with bootstrap random strong password.
	loginBody, _ := json.Marshal(map[string]string{
		"username": initRes.Settings.Username,
		"password": initRes.PlainPassword,
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, base+"/api/auth/login", bytes.NewReader(loginBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on login, got %d: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}

	// 5. Configure bound autocert domain & verify default VLESS-WS-TLS inbound auto-fills SNI and cert paths.
	setBody, _ := json.Marshal(map[string]any{
		"tls_mode":   "autocert",
		"tls_domain": "xui.example.com",
	})
	reqSet := httptest.NewRequest(http.MethodPut, base+"/api/settings", bytes.NewReader(setBody))
	for _, c := range cookies {
		reqSet.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqSet)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 updating settings, got %d: %s", rec.Code, rec.Body.String())
	}

	inBody, _ := json.Marshal(map[string]any{
		"remark":  "Test-WS-TLS",
		"port":    8443,
		"enabled": true,
	})
	req := httptest.NewRequest(http.MethodPost, base+"/api/inbounds", bytes.NewReader(inBody))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating inbound, got %d: %s", rec.Code, rec.Body.String())
	}
	var createdResp struct {
		Inbound struct {
			Protocol string `json:"protocol"`
			Network  string `json:"network"`
			Security string `json:"security"`
			SNI      string `json:"sni"`
			CertFile string `json:"cert_file"`
			KeyFile  string `json:"key_file"`
			WSPath   string `json:"ws_path"`
		} `json:"inbound"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createdResp); err != nil {
		t.Fatalf("decode inbound resp failed: %v", err)
	}
	wantCert := filepath.Join(dir, "certs", "xui.example.com")
	if createdResp.Inbound.Protocol != "vless" || createdResp.Inbound.Network != "ws" || createdResp.Inbound.Security != "tls" {
		t.Fatalf("expected default vless/ws/tls, got %+v", createdResp.Inbound)
	}
	if createdResp.Inbound.SNI != "xui.example.com" || createdResp.Inbound.CertFile != wantCert || createdResp.Inbound.KeyFile != wantCert {
		t.Fatalf("expected auto-filled cert %q, got %+v", wantCert, createdResp.Inbound)
	}
	if createdResp.Inbound.WSPath == "" {
		t.Fatal("expected auto-generated ws_path")
	}

	// 6. Universal subscription endpoint works with secret token, 404 with wrong token.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub/wrongtoken", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for wrong sub token, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub/"+initRes.Settings.SubToken, nil))
	if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("expected 200 and non-empty subscription, got %d len=%d", rec.Code, rec.Body.Len())
	}
}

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

	// 5. Create VLESS-REALITY inbound with automatic keypair generation.
	inBody, _ := json.Marshal(map[string]any{
		"remark":   "Test-REALITY",
		"port":     443,
		"protocol": "vless",
		"network":  "tcp",
		"security": "reality",
		"enabled":  true,
		"sniffing": true,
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

package security

import (
	"testing"
	"time"
)

func TestRealityKeyPairAndUUID(t *testing.T) {
	priv, pub, err := GenerateRealityKeyPair()
	if err != nil {
		t.Fatalf("GenerateRealityKeyPair error: %v", err)
	}
	if len(priv) != 43 || len(pub) != 43 {
		t.Fatalf("expected 43-char RawURLEncoded X25519 keys, got priv=%d pub=%d", len(priv), len(pub))
	}
	if priv == pub {
		t.Fatal("private key must not equal public key")
	}

	uuid, err := GenerateUUID()
	if err != nil || len(uuid) != 36 {
		t.Fatalf("invalid uuid: %q err=%v", uuid, err)
	}
}

func TestPasswordAndSession(t *testing.T) {
	pwd, err := RandomPassword(16)
	if err != nil || len(pwd) != 16 {
		t.Fatalf("RandomPassword failed: %v", err)
	}
	hash, err := HashPassword(pwd)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !VerifyPassword(hash, pwd) {
		t.Fatal("expected password to verify")
	}
	if VerifyPassword(hash, "wrong-password") {
		t.Fatal("expected wrong password to fail")
	}

	sec, _ := RandomHex(32)
	tok, err := SignSession(sec, "admin", time.Hour)
	if err != nil {
		t.Fatalf("SignSession failed: %v", err)
	}
	user, ok := VerifySession(sec, tok)
	if !ok || user != "admin" {
		t.Fatalf("VerifySession failed: ok=%v user=%q", ok, user)
	}
	if _, ok := VerifySession(sec, tok+"tamper"); ok {
		t.Fatal("tampered session must be rejected")
	}
}

func TestTOTPAndLimiter(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	now := time.Now()
	code, err := GenerateTOTPCode(secret, now)
	if err != nil || len(code) != 6 {
		t.Fatalf("GenerateTOTPCode failed: code=%q err=%v", code, err)
	}
	if !VerifyTOTPCode(secret, code, now) {
		t.Fatal("expected valid TOTP code")
	}
	if VerifyTOTPCode(secret, "000000", now) && code != "000000" {
		t.Fatal("expected invalid TOTP code to be rejected")
	}

	lim := NewLoginLimiter(3, time.Minute)
	lim.RecordFailure("1.2.3.4")
	lim.RecordFailure("1.2.3.4")
	locked, _ := lim.RecordFailure("1.2.3.4")
	if !locked {
		t.Fatal("expected lockout on 3rd failure")
	}
	if blocked, _ := lim.IsBlocked("1.2.3.4"); !blocked {
		t.Fatal("expected IP to be blocked")
	}
	lim.Reset("1.2.3.4")
	if blocked, _ := lim.IsBlocked("1.2.3.4"); blocked {
		t.Fatal("expected IP block to clear after Reset")
	}
}

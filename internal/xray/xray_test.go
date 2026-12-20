package xray

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/guxi666/x-vault/internal/model"
)

func TestBuildConfigAndLinks(t *testing.T) {
	st := model.State{
		Version: 1,
		Settings: model.PanelSettings{
			PrivacyNoLog: true,
			XrayLogLevel: "warning",
		},
		Inbounds: []model.Inbound{
			{
				ID:       "in1",
				Remark:   "Main-REALITY",
				Enabled:  true,
				Port:     443,
				Protocol: "vless",
				Network:  "tcp",
				Security: "reality",
				Sniffing: true,
				Reality: model.RealityConfig{
					Dest:        "www.microsoft.com:443",
					ServerNames: []string{"www.microsoft.com"},
					PrivateKey:  "privkey_sample",
					PublicKey:   "pubkey_sample",
					ShortIDs:    []string{"a1b2c3d4"},
					Fingerprint: "chrome",
				},
				Clients: []model.Client{
					{ID: "11111111-2222-4333-8444-555555555555", Email: "iPhone", Flow: "xtls-rprx-vision", Enabled: true},
					{ID: "66666666-7777-4888-8999-000000000000", Email: "MacBook", Flow: "xtls-rprx-vision", Enabled: true},
				},
			},
		},
	}

	raw, err := BuildConfig(st)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("generated config is invalid JSON: %v", err)
	}
	logSection := parsed["log"].(map[string]any)
	if logSection["access"] != "none" {
		t.Fatalf("expected privacy access=none, got %v", logSection["access"])
	}

	links := BuildClientLinks(st.Inbounds[0], "1.2.3.4")
	if len(links) != 2 {
		t.Fatalf("expected 2 device links, got %d", len(links))
	}
	if !strings.HasPrefix(links[0].URI, "vless://") || !strings.Contains(links[0].URI, "security=reality") || !strings.Contains(links[0].URI, "pbk=pubkey_sample") {
		t.Fatalf("unexpected VLESS-REALITY link: %s", links[0].URI)
	}

	sub := BuildSubscription(st.Inbounds, "1.2.3.4")
	decoded, err := base64.StdEncoding.DecodeString(sub)
	if err != nil {
		t.Fatalf("subscription is not valid base64: %v", err)
	}
	if len(strings.Split(strings.TrimSpace(string(decoded)), "\n")) != 2 {
		t.Fatalf("expected 2 lines in decoded subscription, got:\n%s", string(decoded))
	}
}

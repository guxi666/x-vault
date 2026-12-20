package xray

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/guxi666/x-vault/internal/model"
)

// BuildConfig builds a complete, privacy-hardened Xray-core JSON configuration from current panel state.
func BuildConfig(state model.State) ([]byte, error) {
	nowUnix := time.Now().Unix()
	logCfg := map[string]any{
		"loglevel": state.Settings.XrayLogLevel,
	}
	if logCfg["loglevel"] == "" {
		logCfg["loglevel"] = "warning"
	}
	if state.Settings.PrivacyNoLog {
		logCfg["access"] = "none"
		logCfg["dnsLog"] = false
	}

	inbounds := make([]map[string]any, 0, len(state.Inbounds))
	for _, in := range state.Inbounds {
		if !in.Enabled {
			continue
		}
		built, err := buildInbound(in, nowUnix)
		if err != nil {
			return nil, fmt.Errorf("inbound %q (%d): %w", in.Remark, in.Port, err)
		}
		inbounds = append(inbounds, built)
	}

	cfg := map[string]any{
		"log":      logCfg,
		"inbounds": inbounds,
		"outbounds": []map[string]any{
			{
				"tag":      "direct",
				"protocol": "freedom",
				"settings": map[string]any{
					"domainStrategy": "AsIs",
				},
			},
			{
				"tag":      "block",
				"protocol": "blackhole",
				"settings": map[string]any{},
			},
		},
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"rules": []map[string]any{
				{
					"type": "field",
					"ip": []string{
						"10.0.0.0/8",
						"172.16.0.0/12",
						"192.168.0.0/16",
						"127.0.0.0/8",
						"169.254.0.0/16",
						"::1/128",
						"fc00::/7",
					},
					"outboundTag": "block",
				},
			},
		},
	}

	return json.MarshalIndent(cfg, "", "  ")
}

func activeClients(clients []model.Client, nowUnix int64) []model.Client {
	out := make([]model.Client, 0, len(clients))
	for _, c := range clients {
		if !c.Enabled {
			continue
		}
		if c.ExpiryTime > 0 && c.ExpiryTime < nowUnix {
			continue
		}
		if c.LimitGB > 0 && float64(c.UsedBytes) >= c.LimitGB*1024*1024*1024 {
			continue
		}
		out = append(out, c)
	}
	return out
}

func buildInbound(in model.Inbound, nowUnix int64) (map[string]any, error) {
	listen := in.Listen
	if listen == "" {
		listen = "0.0.0.0"
	}
	tag := in.Tag
	if tag == "" {
		tag = fmt.Sprintf("in-%s-%d", in.Protocol, in.Port)
	}

	clients := activeClients(in.Clients, nowUnix)
	var settings map[string]any

	switch strings.ToLower(in.Protocol) {
	case "vless":
		list := make([]map[string]any, 0, len(clients))
		for _, c := range clients {
			entry := map[string]any{
				"id":    c.ID,
				"email": c.Email,
			}
			if c.Flow != "" && (in.Network == "" || in.Network == "tcp") && (in.Security == "reality" || in.Security == "tls") {
				entry["flow"] = c.Flow
			}
			list = append(list, entry)
		}
		settings = map[string]any{
			"clients":    list,
			"decryption": "none",
		}

	case "vmess":
		list := make([]map[string]any, 0, len(clients))
		for _, c := range clients {
			list = append(list, map[string]any{
				"id":      c.ID,
				"alterId": 0,
				"email":   c.Email,
			})
		}
		settings = map[string]any{
			"clients": list,
		}

	case "trojan":
		list := make([]map[string]any, 0, len(clients))
		for _, c := range clients {
			list = append(list, map[string]any{
				"password": c.ID,
				"email":    c.Email,
			})
		}
		settings = map[string]any{
			"clients": list,
		}

	case "shadowsocks":
		method := in.SSMethod
		if method == "" {
			method = "2022-blake3-aes-128-gcm"
		}
		if len(clients) > 0 && strings.HasPrefix(method, "2022-") {
			list := make([]map[string]any, 0, len(clients))
			for _, c := range clients {
				list = append(list, map[string]any{
					"password": c.ID,
					"email":    c.Email,
				})
			}
			settings = map[string]any{
				"method":   method,
				"password": in.SSPassword,
				"clients":  list,
				"network":  "tcp,udp",
			}
		} else {
			pwd := in.SSPassword
			if pwd == "" && len(clients) > 0 {
				pwd = clients[0].ID
			}
			settings = map[string]any{
				"method":   method,
				"password": pwd,
				"network":  "tcp,udp",
			}
		}

	case "socks":
		accounts := make([]map[string]any, 0, len(clients))
		for _, c := range clients {
			accounts = append(accounts, map[string]any{
				"user": c.Email,
				"pass": c.ID,
			})
		}
		settings = map[string]any{
			"auth":     "password",
			"accounts": accounts,
			"udp":      true,
		}

	case "http":
		accounts := make([]map[string]any, 0, len(clients))
		for _, c := range clients {
			accounts = append(accounts, map[string]any{
				"user": c.Email,
				"pass": c.ID,
			})
		}
		settings = map[string]any{
			"accounts": accounts,
		}

	default:
		return nil, fmt.Errorf("unsupported protocol: %s", in.Protocol)
	}

	result := map[string]any{
		"tag":      tag,
		"listen":   listen,
		"port":     in.Port,
		"protocol": strings.ToLower(in.Protocol),
		"settings": settings,
	}

	if in.Protocol != "socks" && in.Protocol != "http" {
		result["streamSettings"] = buildStreamSettings(in)
	}

	if in.Sniffing {
		result["sniffing"] = map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls", "quic"},
			"routeOnly":    false,
		}
	}

	return result, nil
}

func buildStreamSettings(in model.Inbound) map[string]any {
	network := strings.ToLower(in.Network)
	if network == "" {
		network = "tcp"
	}
	security := strings.ToLower(in.Security)
	if security == "" {
		security = "none"
	}

	stream := map[string]any{
		"network":  network,
		"security": security,
	}

	switch network {
	case "ws":
		wsPath := in.WSPath
		if wsPath == "" {
			wsPath = "/"
		}
		ws := map[string]any{"path": wsPath}
		if in.WSHost != "" {
			ws["headers"] = map[string]string{"Host": in.WSHost}
		}
		stream["wsSettings"] = ws
	case "grpc":
		svc := in.GRPCService
		if svc == "" {
			svc = "grpc"
		}
		stream["grpcSettings"] = map[string]any{
			"serviceName": svc,
		}
	case "xhttp":
		p := in.WSPath
		if p == "" {
			p = "/"
		}
		stream["xhttpSettings"] = map[string]any{
			"path": p,
		}
	}

	switch security {
	case "reality":
		dest := in.Reality.Dest
		if dest == "" {
			dest = "addons.mozilla.org:443"
		}
		serverNames := in.Reality.ServerNames
		if len(serverNames) == 0 {
			host := strings.Split(dest, ":")[0]
			serverNames = []string{host}
		}
		shortIDs := in.Reality.ShortIDs
		if len(shortIDs) == 0 {
			shortIDs = []string{""}
		}
		stream["realitySettings"] = map[string]any{
			"show":        false,
			"dest":        dest,
			"xver":        0,
			"serverNames": serverNames,
			"privateKey":  in.Reality.PrivateKey,
			"shortIds":    shortIDs,
		}
	case "tls":
		tlsCfg := map[string]any{
			"minVersion": "1.2",
			"alpn":       []string{"h2", "http/1.1"},
		}
		if in.SNI != "" {
			tlsCfg["serverName"] = in.SNI
		}
		if in.CertFile != "" && in.KeyFile != "" {
			tlsCfg["certificates"] = []map[string]any{
				{
					"certificateFile": in.CertFile,
					"keyFile":         in.KeyFile,
				},
			}
		}
		stream["tlsSettings"] = tlsCfg
	}

	return stream
}

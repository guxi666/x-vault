package xray

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/guxi666/x-vault/internal/model"
)

// ClientLink represents a generated share URI for a specific client/device.
type ClientLink struct {
	InboundID  string `json:"inbound_id"`
	Remark     string `json:"remark"`
	Protocol   string `json:"protocol"`
	ClientName string `json:"client_name"`
	URI        string `json:"uri"`
}

// BuildClientLinks generates shareable proxy URIs for every enabled client on an inbound.
func BuildClientLinks(in model.Inbound, host string) []ClientLink {
	if host == "" {
		host = "YOUR_SERVER_IP"
	}
	links := make([]ClientLink, 0, len(in.Clients))
	if len(in.Clients) == 0 && strings.ToLower(in.Protocol) == "shadowsocks" && in.SSPassword != "" {
		uri := buildShadowsocksLink(in, host, in.SSPassword, in.Remark)
		links = append(links, ClientLink{
			InboundID:  in.ID,
			Remark:     in.Remark,
			Protocol:   in.Protocol,
			ClientName: "default",
			URI:        uri,
		})
		return links
	}

	for _, c := range in.Clients {
		if !c.Enabled {
			continue
		}
		name := in.Remark
		if c.Email != "" && c.Email != "default" {
			name = fmt.Sprintf("%s-%s", in.Remark, c.Email)
		}
		var uri string
		switch strings.ToLower(in.Protocol) {
		case "vless":
			uri = buildVLESSLink(in, c, host, name)
		case "vmess":
			uri = buildVMessLink(in, c, host, name)
		case "trojan":
			uri = buildTrojanLink(in, c, host, name)
		case "shadowsocks":
			pwd := c.ID
			if strings.HasPrefix(in.SSMethod, "2022-") && in.SSPassword != "" {
				pwd = in.SSPassword + ":" + c.ID
			}
			uri = buildShadowsocksLink(in, host, pwd, name)
		default:
			continue
		}
		if uri != "" {
			links = append(links, ClientLink{
				InboundID:  in.ID,
				Remark:     in.Remark,
				Protocol:   in.Protocol,
				ClientName: c.Email,
				URI:        uri,
			})
		}
	}
	return links
}

// BuildSubscription generates a standard Base64 subscription payload across all enabled inbounds.
func BuildSubscription(inbounds []model.Inbound, host string) string {
	var uris []string
	for _, in := range inbounds {
		if !in.Enabled {
			continue
		}
		for _, link := range BuildClientLinks(in, host) {
			uris = append(uris, link.URI)
		}
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(uris, "\n")))
}

func formatHost(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func buildVLESSLink(in model.Inbound, c model.Client, host, name string) string {
	q := url.Values{}
	netType := in.Network
	if netType == "" {
		netType = "tcp"
	}
	q.Set("type", netType)
	q.Set("encryption", "none")

	sec := in.Security
	if sec == "" {
		sec = "none"
	}
	q.Set("security", sec)

	if sec == "reality" {
		if in.Reality.PublicKey != "" {
			q.Set("pbk", in.Reality.PublicKey)
		}
		fp := in.Reality.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		q.Set("fp", fp)
		if len(in.Reality.ServerNames) > 0 {
			q.Set("sni", in.Reality.ServerNames[0])
		}
		if len(in.Reality.ShortIDs) > 0 && in.Reality.ShortIDs[0] != "" {
			q.Set("sid", in.Reality.ShortIDs[0])
		}
		q.Set("spx", "/")
		if c.Flow != "" && netType == "tcp" {
			q.Set("flow", c.Flow)
		}
	} else if sec == "tls" {
		if in.SNI != "" {
			q.Set("sni", in.SNI)
		}
		if c.Flow != "" && netType == "tcp" {
			q.Set("flow", c.Flow)
		}
	}

	if netType == "ws" || netType == "xhttp" {
		if in.WSPath != "" {
			q.Set("path", in.WSPath)
		}
		if in.WSHost != "" {
			q.Set("host", in.WSHost)
		}
	} else if netType == "grpc" && in.GRPCService != "" {
		q.Set("serviceName", in.GRPCService)
	}

	return fmt.Sprintf("vless://%s@%s:%d?%s#%s",
		url.PathEscape(c.ID), formatHost(host), in.Port, q.Encode(), url.QueryEscape(name))
}

func buildVMessLink(in model.Inbound, c model.Client, host, name string) string {
	netType := in.Network
	if netType == "" {
		netType = "tcp"
	}
	tls := ""
	if in.Security == "tls" {
		tls = "tls"
	}
	payload := map[string]any{
		"v":    "2",
		"ps":   name,
		"add":  host,
		"port": fmt.Sprintf("%d", in.Port),
		"id":   c.ID,
		"aid":  "0",
		"scy":  "auto",
		"net":  netType,
		"type": "none",
		"host": in.WSHost,
		"path": in.WSPath,
		"tls":  tls,
		"sni":  in.SNI,
	}
	if netType == "grpc" {
		payload["path"] = in.GRPCService
	}
	raw, _ := json.Marshal(payload)
	return "vmess://" + base64.StdEncoding.EncodeToString(raw)
}

func buildTrojanLink(in model.Inbound, c model.Client, host, name string) string {
	q := url.Values{}
	netType := in.Network
	if netType == "" {
		netType = "tcp"
	}
	q.Set("type", netType)
	sec := in.Security
	if sec == "" {
		sec = "tls"
	}
	q.Set("security", sec)
	if in.SNI != "" {
		q.Set("sni", in.SNI)
	}
	if netType == "ws" {
		if in.WSPath != "" {
			q.Set("path", in.WSPath)
		}
		if in.WSHost != "" {
			q.Set("host", in.WSHost)
		}
	} else if netType == "grpc" && in.GRPCService != "" {
		q.Set("serviceName", in.GRPCService)
	}
	return fmt.Sprintf("trojan://%s@%s:%d?%s#%s",
		url.PathEscape(c.ID), formatHost(host), in.Port, q.Encode(), url.QueryEscape(name))
}

func buildShadowsocksLink(in model.Inbound, host, password, name string) string {
	method := in.SSMethod
	if method == "" {
		method = "2022-blake3-aes-128-gcm"
	}
	userInfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
	return fmt.Sprintf("ss://%s@%s:%d#%s",
		userInfo, formatHost(host), in.Port, url.QueryEscape(name))
}

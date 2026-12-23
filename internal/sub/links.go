package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/SPW-SL/SPW-XUI/internal/store"
)

type Pair struct {
	Client  store.Client
	Inbound store.Inbound
}

func ResolveHostPort(ib store.Inbound, fallbackHost string) (string, int) {
	host := strings.TrimSpace(ib.Stream.ExternalHost)
	if host == "" {
		host = strings.TrimSpace(fallbackHost)
	}
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	port := ib.Port
	if ib.Stream.ExternalPort > 0 {
		port = ib.Stream.ExternalPort
	}
	return host, port
}

// BuildShareURI creates a standard share link (vless://, vmess://, trojan://, ss://, socks://) for a client.
func BuildShareURI(ib store.Inbound, c store.Client, fallbackHost string) string {
	host, port := ResolveHostPort(ib, fallbackHost)
	label := strings.TrimSpace(ib.Remark + "-" + c.Email)
	if ib.Remark == "" {
		label = c.Email
	}

	switch ib.Protocol {
	case "vless":
		q := url.Values{}
		q.Set("type", nonEmpty(ib.Stream.Network, "tcp"))
		q.Set("encryption", nonEmpty(ib.ProtocolSettings.Decryption, "none"))
		q.Set("security", nonEmpty(ib.Stream.Security, "none"))
		applyTransportQuery(q, ib.Stream)
		applySecurityQuery(q, ib.Stream)
		if c.Flow != "" && ib.Stream.Network == "tcp" && (ib.Stream.Security == "reality" || ib.Stream.Security == "tls") {
			q.Set("flow", c.Flow)
		}
		return fmt.Sprintf("vless://%s@%s:%d?%s#%s",
			url.PathEscape(c.UUID), formatHost(host), port, q.Encode(), url.PathEscape(label))

	case "vmess":
		netType := nonEmpty(ib.Stream.Network, "tcp")
		hdrType := "none"
		reqHost := ""
		reqPath := ""
		switch netType {
		case "tcp":
			if ib.Stream.TCPHeaderType == "http" {
				hdrType = "http"
				reqHost = ib.Stream.TCPHost
				reqPath = nonEmpty(ib.Stream.TCPPath, "/")
			}
		case "ws":
			reqHost = ib.Stream.WSHost
			reqPath = nonEmpty(ib.Stream.WSPath, "/")
		case "grpc":
			reqPath = ib.Stream.GRPCServiceName
			if ib.Stream.GRPCMultiMode {
				hdrType = "multi"
			}
		case "httpupgrade":
			reqHost = ib.Stream.HTTPUpgradeHost
			reqPath = nonEmpty(ib.Stream.HTTPUpgradePath, "/")
		case "xhttp":
			reqHost = ib.Stream.XHTTPHost
			reqPath = nonEmpty(ib.Stream.XHTTPPath, "/")
		}
		tlsStr := ""
		if ib.Stream.Security == "tls" {
			tlsStr = "tls"
		}
		vmessObj := map[string]any{
			"v":    "2",
			"ps":   label,
			"add":  host,
			"port": fmt.Sprintf("%d", port),
			"id":   c.UUID,
			"aid":  "0",
			"scy":  "auto",
			"net":  netType,
			"type": hdrType,
			"host": reqHost,
			"path": reqPath,
			"tls":  tlsStr,
			"sni":  ib.Stream.TLSServerName,
			"alpn": strings.Join(ib.Stream.TLSALPN, ","),
			"fp":   ib.Stream.TLSFingerprint,
		}
		raw, _ := json.Marshal(vmessObj)
		return "vmess://" + base64.StdEncoding.EncodeToString(raw)

	case "trojan":
		pw := nonEmpty(c.Password, c.UUID)
		q := url.Values{}
		q.Set("type", nonEmpty(ib.Stream.Network, "tcp"))
		q.Set("security", nonEmpty(ib.Stream.Security, "tls"))
		applyTransportQuery(q, ib.Stream)
		applySecurityQuery(q, ib.Stream)
		return fmt.Sprintf("trojan://%s@%s:%d?%s#%s",
			url.PathEscape(pw), formatHost(host), port, q.Encode(), url.PathEscape(label))

	case "shadowsocks":
		method := nonEmpty(ib.ProtocolSettings.Method, "chacha20-ietf-poly1305")
		userKey := nonEmpty(c.Password, c.UUID)
		cred := method + ":" + userKey
		if strings.HasPrefix(method, "2022-") && ib.ProtocolSettings.Password != "" {
			cred = method + ":" + ib.ProtocolSettings.Password + ":" + userKey
		}
		b64 := base64.RawURLEncoding.EncodeToString([]byte(cred))
		return fmt.Sprintf("ss://%s@%s:%d#%s", b64, formatHost(host), port, url.PathEscape(label))

	case "mixed":
		cred := base64.StdEncoding.EncodeToString([]byte(c.UUID + ":" + c.Password))
		return fmt.Sprintf("socks://%s@%s:%d#%s", cred, formatHost(host), port, url.PathEscape(label))
	}
	return ""
}

func applyTransportQuery(q url.Values, st store.StreamSettings) {
	switch st.Network {
	case "tcp":
		if st.TCPHeaderType == "http" {
			q.Set("headerType", "http")
			if st.TCPHost != "" {
				q.Set("host", st.TCPHost)
			}
			q.Set("path", nonEmpty(st.TCPPath, "/"))
		}
	case "ws":
		q.Set("path", nonEmpty(st.WSPath, "/"))
		if st.WSHost != "" {
			q.Set("host", st.WSHost)
		}
	case "grpc":
		if st.GRPCServiceName != "" {
			q.Set("serviceName", st.GRPCServiceName)
		}
		if st.GRPCMultiMode {
			q.Set("mode", "multi")
		} else {
			q.Set("mode", "gun")
		}
	case "httpupgrade":
		q.Set("path", nonEmpty(st.HTTPUpgradePath, "/"))
		if st.HTTPUpgradeHost != "" {
			q.Set("host", st.HTTPUpgradeHost)
		}
	case "xhttp":
		q.Set("path", nonEmpty(st.XHTTPPath, "/"))
		if st.XHTTPHost != "" {
			q.Set("host", st.XHTTPHost)
		}
		if st.XHTTPMode != "" {
			q.Set("mode", st.XHTTPMode)
		}
	}
}

func applySecurityQuery(q url.Values, st store.StreamSettings) {
	switch st.Security {
	case "tls":
		if st.TLSServerName != "" {
			q.Set("sni", st.TLSServerName)
		}
		if len(st.TLSALPN) > 0 {
			q.Set("alpn", strings.Join(st.TLSALPN, ","))
		}
		q.Set("fp", nonEmpty(st.TLSFingerprint, "chrome"))
		if st.TLSAllowInsecure {
			q.Set("allowInsecure", "1")
		}
	case "reality":
		if st.RealityPublicKey != "" {
			q.Set("pbk", st.RealityPublicKey)
		}
		if len(st.RealityServerNames) > 0 {
			q.Set("sni", st.RealityServerNames[0])
		}
		if len(st.RealityShortIds) > 0 && st.RealityShortIds[0] != "" {
			q.Set("sid", st.RealityShortIds[0])
		}
		if st.RealitySpiderX != "" {
			q.Set("spx", st.RealitySpiderX)
		}
		q.Set("fp", nonEmpty(st.RealityFingerprint, "chrome"))
	}
}

// BuildBase64Sub produces standard V2Ray/Shadowrocket/Hiddify base64-encoded subscription content.
func BuildBase64Sub(pairs []Pair, fallbackHost string) string {
	var lines []string
	for _, p := range pairs {
		u := BuildShareURI(p.Inbound, p.Client, fallbackHost)
		if u != "" {
			lines = append(lines, u)
		}
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
}

// BuildClashMetaYAML produces a Clash Meta (Mihomo) YAML configuration for all matched subscription nodes.
func BuildClashMetaYAML(pairs []Pair, fallbackHost string) string {
	var sb strings.Builder
	sb.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: true\n\nproxies:\n")

	var names []string
	for i, p := range pairs {
		ib, c := p.Inbound, p.Client
		host, port := ResolveHostPort(ib, fallbackHost)
		name := fmt.Sprintf("%s-%s-%d", nonEmpty(ib.Remark, ib.Protocol), c.Email, i+1)
		name = strings.ReplaceAll(name, `"`, "")

		switch ib.Protocol {
		case "vless":
			names = append(names, name)
			fmt.Fprintf(&sb, "  - name: %q\n    type: vless\n    server: %q\n    port: %d\n    uuid: %q\n    udp: true\n",
				name, host, port, c.UUID)
			fmt.Fprintf(&sb, "    network: %q\n", nonEmpty(ib.Stream.Network, "tcp"))
			if ib.Stream.Security == "tls" || ib.Stream.Security == "reality" {
				sb.WriteString("    tls: true\n")
				fmt.Fprintf(&sb, "    client-fingerprint: %q\n", nonEmpty(ib.Stream.RealityFingerprint, nonEmpty(ib.Stream.TLSFingerprint, "chrome")))
			}
			if ib.Stream.Security == "tls" && ib.Stream.TLSServerName != "" {
				fmt.Fprintf(&sb, "    servername: %q\n", ib.Stream.TLSServerName)
			}
			if ib.Stream.Security == "reality" {
				sni := ""
				if len(ib.Stream.RealityServerNames) > 0 {
					sni = ib.Stream.RealityServerNames[0]
				}
				sid := ""
				if len(ib.Stream.RealityShortIds) > 0 {
					sid = ib.Stream.RealityShortIds[0]
				}
				if sni != "" {
					fmt.Fprintf(&sb, "    servername: %q\n", sni)
				}
				if c.Flow != "" && ib.Stream.Network == "tcp" {
					fmt.Fprintf(&sb, "    flow: %q\n", c.Flow)
				}
				fmt.Fprintf(&sb, "    reality-opts:\n      public-key: %q\n      short-id: %q\n",
					ib.Stream.RealityPublicKey, sid)
			}
			if ib.Stream.Network == "ws" {
				fmt.Fprintf(&sb, "    ws-opts:\n      path: %q\n", nonEmpty(ib.Stream.WSPath, "/"))
				if ib.Stream.WSHost != "" {
					fmt.Fprintf(&sb, "      headers:\n        Host: %q\n", ib.Stream.WSHost)
				}
			} else if ib.Stream.Network == "grpc" {
				fmt.Fprintf(&sb, "    grpc-opts:\n      grpc-service-name: %q\n", ib.Stream.GRPCServiceName)
			}

		case "vmess":
			names = append(names, name)
			fmt.Fprintf(&sb, "  - name: %q\n    type: vmess\n    server: %q\n    port: %d\n    uuid: %q\n    alterId: 0\n    cipher: auto\n    udp: true\n    network: %q\n",
				name, host, port, c.UUID, nonEmpty(ib.Stream.Network, "tcp"))
			if ib.Stream.Security == "tls" {
				sb.WriteString("    tls: true\n")
				if ib.Stream.TLSServerName != "" {
					fmt.Fprintf(&sb, "    servername: %q\n", ib.Stream.TLSServerName)
				}
			}
			if ib.Stream.Network == "ws" {
				fmt.Fprintf(&sb, "    ws-opts:\n      path: %q\n", nonEmpty(ib.Stream.WSPath, "/"))
				if ib.Stream.WSHost != "" {
					fmt.Fprintf(&sb, "      headers:\n        Host: %q\n", ib.Stream.WSHost)
				}
			}

		case "trojan":
			names = append(names, name)
			fmt.Fprintf(&sb, "  - name: %q\n    type: trojan\n    server: %q\n    port: %d\n    password: %q\n    udp: true\n    network: %q\n",
				name, host, port, nonEmpty(c.Password, c.UUID), nonEmpty(ib.Stream.Network, "tcp"))
			if ib.Stream.TLSServerName != "" {
				fmt.Fprintf(&sb, "    sni: %q\n", ib.Stream.TLSServerName)
			}

		case "shadowsocks":
			names = append(names, name)
			method := nonEmpty(ib.ProtocolSettings.Method, "chacha20-ietf-poly1305")
			pw := nonEmpty(c.Password, c.UUID)
			if strings.HasPrefix(method, "2022-") && ib.ProtocolSettings.Password != "" {
				pw = ib.ProtocolSettings.Password + ":" + pw
			}
			fmt.Fprintf(&sb, "  - name: %q\n    type: ss\n    server: %q\n    port: %d\n    cipher: %q\n    password: %q\n    udp: true\n",
				name, host, port, method, pw)
		}
	}

	sb.WriteString("\nproxy-groups:\n  - name: \"SPW-Proxy\"\n    type: select\n    proxies:\n      - \"Auto-Best\"\n")
	for _, n := range names {
		fmt.Fprintf(&sb, "      - %q\n", n)
	}
	sb.WriteString("      - DIRECT\n  - name: \"Auto-Best\"\n    type: url-test\n    url: http://www.gstatic.com/generate_204\n    interval: 300\n    proxies:\n")
	for _, n := range names {
		fmt.Fprintf(&sb, "      - %q\n", n)
	}
	sb.WriteString("\nrules:\n  - GEOIP,PRIVATE,DIRECT,no-resolve\n  - MATCH,SPW-Proxy\n")
	return sb.String()
}

// BuildSingBoxJSON generates a Sing-box configuration JSON for all matched subscription nodes.
func BuildSingBoxJSON(pairs []Pair, fallbackHost string) string {
	var outbounds []map[string]any
	var tags []string

	for i, p := range pairs {
		ib, c := p.Inbound, p.Client
		host, port := ResolveHostPort(ib, fallbackHost)
		tag := fmt.Sprintf("%s-%s-%d", nonEmpty(ib.Remark, ib.Protocol), c.Email, i+1)

		var ob map[string]any
		switch ib.Protocol {
		case "vless":
			ob = map[string]any{
				"type":        "vless",
				"tag":         tag,
				"server":      host,
				"server_port": port,
				"uuid":        c.UUID,
			}
			if c.Flow != "" && ib.Stream.Network == "tcp" && (ib.Stream.Security == "reality" || ib.Stream.Security == "tls") {
				ob["flow"] = c.Flow
			}
		case "vmess":
			ob = map[string]any{
				"type":        "vmess",
				"tag":         tag,
				"server":      host,
				"server_port": port,
				"uuid":        c.UUID,
				"security":    "auto",
			}
		case "trojan":
			ob = map[string]any{
				"type":        "trojan",
				"tag":         tag,
				"server":      host,
				"server_port": port,
				"password":    nonEmpty(c.Password, c.UUID),
			}
		case "shadowsocks":
			method := nonEmpty(ib.ProtocolSettings.Method, "chacha20-ietf-poly1305")
			pw := nonEmpty(c.Password, c.UUID)
			if strings.HasPrefix(method, "2022-") && ib.ProtocolSettings.Password != "" {
				pw = ib.ProtocolSettings.Password + ":" + pw
			}
			ob = map[string]any{
				"type":        "shadowsocks",
				"tag":         tag,
				"server":      host,
				"server_port": port,
				"method":      method,
				"password":    pw,
			}
		default:
			continue
		}

		if ib.Stream.Security == "tls" {
			ob["tls"] = map[string]any{
				"enabled":     true,
				"server_name": nonEmpty(ib.Stream.TLSServerName, host),
				"insecure":    ib.Stream.TLSAllowInsecure,
				"utls":        map[string]any{"enabled": true, "fingerprint": nonEmpty(ib.Stream.TLSFingerprint, "chrome")},
			}
		} else if ib.Stream.Security == "reality" {
			sni := host
			if len(ib.Stream.RealityServerNames) > 0 {
				sni = ib.Stream.RealityServerNames[0]
			}
			sid := ""
			if len(ib.Stream.RealityShortIds) > 0 {
				sid = ib.Stream.RealityShortIds[0]
			}
			ob["tls"] = map[string]any{
				"enabled":     true,
				"server_name": sni,
				"utls":        map[string]any{"enabled": true, "fingerprint": nonEmpty(ib.Stream.RealityFingerprint, "chrome")},
				"reality": map[string]any{
					"enabled":    true,
					"public_key": ib.Stream.RealityPublicKey,
					"short_id":   sid,
				},
			}
		}

		if ib.Stream.Network == "ws" {
			tr := map[string]any{
				"type": "ws",
				"path": nonEmpty(ib.Stream.WSPath, "/"),
			}
			if ib.Stream.WSHost != "" {
				tr["headers"] = map[string]any{"Host": ib.Stream.WSHost}
			}
			ob["transport"] = tr
		} else if ib.Stream.Network == "grpc" {
			ob["transport"] = map[string]any{
				"type":         "grpc",
				"service_name": ib.Stream.GRPCServiceName,
			}
		} else if ib.Stream.Network == "httpupgrade" {
			ob["transport"] = map[string]any{
				"type": "httpupgrade",
				"path": nonEmpty(ib.Stream.HTTPUpgradePath, "/"),
				"host": ib.Stream.HTTPUpgradeHost,
			}
		}

		tags = append(tags, tag)
		outbounds = append(outbounds, ob)
	}

	selectorList := append([]string{}, tags...)
	selectorList = append(selectorList, "direct")
	rootOutbounds := []map[string]any{
		{
			"type":      "selector",
			"tag":       "proxy",
			"outbounds": selectorList,
		},
	}
	rootOutbounds = append(rootOutbounds, outbounds...)
	rootOutbounds = append(rootOutbounds,
		map[string]any{"type": "direct", "tag": "direct"},
		map[string]any{"type": "block", "tag": "block"},
	)

	cfg := map[string]any{
		"log": map[string]any{"level": "info"},
		"inbounds": []map[string]any{
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080},
		},
		"outbounds": rootOutbounds,
		"route": map[string]any{
			"final": "proxy",
		},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return string(b)
}

// BuildBrowserPortalHTML renders a self-contained HTML subscription status page for end users opening their sub URL in a browser.
func BuildBrowserPortalHTML(subURL string, pairs []Pair, fallbackHost string) string {
	var totalUp, totalDown, maxTotal, minExpiry int64
	var links []string
	clientName := "Subscription"
	for i, p := range pairs {
		if i == 0 {
			clientName = p.Client.Email
		}
		totalUp += p.Client.UpBytes
		totalDown += p.Client.DownBytes
		if p.Client.TotalBytes > maxTotal {
			maxTotal = p.Client.TotalBytes
		}
		if p.Client.ExpiryTime > 0 && (minExpiry == 0 || p.Client.ExpiryTime < minExpiry) {
			minExpiry = p.Client.ExpiryTime
		}
		if u := BuildShareURI(p.Inbound, p.Client, fallbackHost); u != "" {
			links = append(links, u)
		}
	}

	used := totalUp + totalDown
	quotaText := fmt.Sprintf("%s used (Unlimited)", humanBytes(used))
	pct := 12
	if maxTotal > 0 {
		pct = int((used * 100) / maxTotal)
		if pct > 100 {
			pct = 100
		}
		quotaText = fmt.Sprintf("%s / %s (%d%%)", humanBytes(used), humanBytes(maxTotal), pct)
	}
	expText := "Never Expires"
	if minExpiry > 0 {
		expText = time.UnixMilli(minExpiry).Format("2006-01-02 15:04")
	}

	var linkItems strings.Builder
	for _, l := range links {
		fmt.Fprintf(&linkItems, `<div style="background:#0a1020;border:1px solid #1e293b;border-radius:10px;padding:10px 12px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;gap:10px"><code style="font-size:12px;color:#94a3b8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">%s</code><button onclick="navigator.clipboard.writeText(this.dataset.u);this.textContent='Copied!'" data-u="%s" style="background:#2563eb;color:#fff;border:0;border-radius:7px;padding:6px 12px;cursor:pointer;font-weight:600;flex-shrink:0">Copy</button></div>`,
			html.EscapeString(l), html.EscapeString(l))
	}

	return fmt.Sprintf(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s — SPW X-UI Subscription</title>
<style>body{margin:0;min-height:100vh;background:#070b14;color:#f1f5f9;font-family:system-ui,-apple-system,sans-serif;display:grid;place-items:center;padding:20px;box-sizing:border-box}
.card{width:min(100%%,580px);background:#111827;border:1px solid #1f2937;border-radius:20px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.5)}
.btn{background:#1e293b;color:#fff;border:1px solid #334155;border-radius:9px;padding:9px 14px;cursor:pointer;font-weight:600;font-size:13px;text-decoration:none;display:inline-block}</style></head>
<body><div class="card">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:18px">
<div><h2 style="margin:0;font-size:20px">%s</h2><div style="color:#94a3b8;font-size:13px">SPW X-UI Unified Subscription</div></div>
<span style="background:rgba(16,185,129,.18);color:#34d399;padding:4px 10px;border-radius:99px;font-size:12px;font-weight:700">Active</span></div>
<div style="background:#0b1120;border:1px solid #1e293b;border-radius:12px;padding:16px;margin-bottom:18px">
<div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:8px"><span>Data Usage</span><strong>%s</strong></div>
<div style="height:8px;background:#1e293b;border-radius:99px;overflow:hidden;margin-bottom:10px"><div style="height:100%%;width:%d%%;background:linear-gradient(90deg,#3b82f6,#10b981)"></div></div>
<div style="display:flex;justify-content:space-between;font-size:12.5px;color:#94a3b8"><span>Up: %s &bull; Down: %s</span><span>Expires: %s</span></div></div>
<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px">
<button class="btn" style="background:#2563eb;border-color:transparent" onclick="navigator.clipboard.writeText('%s?raw=1');this.textContent='Copied Sub URL!'">Copy V2Ray / Hiddify Sub</button>
<button class="btn" onclick="navigator.clipboard.writeText('%s?format=clash');this.textContent='Copied Clash URL!'">Copy Clash Meta URL</button>
<button class="btn" onclick="navigator.clipboard.writeText('%s?format=singbox');this.textContent='Copied Sing-box URL!'">Copy Sing-box URL</button></div>
<div style="font-size:12.5px;font-weight:700;color:#94a3b8;text-transform:uppercase;margin-bottom:8px">Direct Node Links (%d)</div>
%s</div></body></html>`,
		html.EscapeString(clientName), html.EscapeString(clientName),
		html.EscapeString(quotaText), pct,
		humanBytes(totalUp), humanBytes(totalDown), html.EscapeString(expText),
		html.EscapeString(subURL), html.EscapeString(subURL), html.EscapeString(subURL),
		len(links), linkItems.String())
}

// UserinfoHeader formats the standard Subscription-Userinfo HTTP header recognized by v2rayNG, Clash, Hiddify, and Shadowrocket.
func UserinfoHeader(pairs []Pair) string {
	var up, down, total, exp int64
	for _, p := range pairs {
		up += p.Client.UpBytes
		down += p.Client.DownBytes
		if p.Client.TotalBytes > total {
			total = p.Client.TotalBytes
		}
		if p.Client.ExpiryTime > 0 && (exp == 0 || p.Client.ExpiryTime < exp) {
			exp = p.Client.ExpiryTime / 1000
		}
	}
	return fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", up, down, total, exp)
}

func formatHost(h string) string {
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		return "[" + h + "]"
	}
	return h
}

func nonEmpty(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

package xray

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/SPW-SL/SPW-XUI/internal/config"
	"github.com/SPW-SL/SPW-XUI/internal/store"
)

const StatsAPIPort = 62789

// BuildConfig generates a complete, valid Xray-core JSON configuration from stored inbounds and routing rules.
func BuildConfig(paths config.Paths, inbounds []store.Inbound, routing store.RoutingConfig) ([]byte, error) {
	accessLog := "none"
	if routing.EnableAccessLog {
		accessLog = paths.XrayAccessLog
	}
	logLevel := routing.LogLevel
	if logLevel == "" {
		logLevel = "warning"
	}

	root := map[string]any{
		"log": map[string]any{
			"access":   accessLog,
			"error":    paths.XrayErrorLog,
			"loglevel": logLevel,
			"dnsLog":   routing.EnableDNSLog,
		},
		"api": map[string]any{
			"tag":      "api",
			"services": []string{"HandlerService", "LoggerService", "StatsService"},
		},
		"stats": map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": map[string]any{
				"statsInboundUplink":    true,
				"statsInboundDownlink":  true,
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		},
	}

	if len(routing.DNSServers) > 0 {
		root["dns"] = map[string]any{
			"servers": routing.DNSServers,
		}
	}

	xrayInbounds := []map[string]any{
		{
			"listen":   "127.0.0.1",
			"port":     StatsAPIPort,
			"protocol": "dokodemo-door",
			"settings": map[string]any{
				"address": "127.0.0.1",
			},
			"tag": "api",
		},
	}

	for _, ib := range inbounds {
		if !ib.Enable {
			continue
		}
		entry, ok := buildInboundEntry(ib)
		if ok {
			xrayInbounds = append(xrayInbounds, entry)
		}
	}
	root["inbounds"] = xrayInbounds

	outbounds := []map[string]any{
		{
			"tag":      "direct",
			"protocol": "freedom",
			"settings": map[string]any{
				"domainStrategy": "AsIs",
			},
		},
		{
			"tag":      "blocked",
			"protocol": "blackhole",
			"settings": map[string]any{},
		},
	}

	if routing.Warp.Enabled && routing.Warp.PrivateKey != "" && routing.Warp.PeerPublicKey != "" {
		addrs := []string{}
		if routing.Warp.IPv4 != "" {
			addrs = append(addrs, routing.Warp.IPv4)
		} else {
			addrs = append(addrs, "172.16.0.2/32")
		}
		if routing.Warp.IPv6 != "" {
			addrs = append(addrs, routing.Warp.IPv6)
		}
		endpoint := routing.Warp.Endpoint
		if endpoint == "" {
			endpoint = "engage.cloudflareclient.com:2408"
		}
		peer := map[string]any{
			"publicKey": routing.Warp.PeerPublicKey,
			"endpoint":  endpoint,
		}
		wgSettings := map[string]any{
			"secretKey": routing.Warp.PrivateKey,
			"address":   addrs,
			"peers":     []map[string]any{peer},
			"mtu":       1280,
		}
		if len(routing.Warp.Reserved) == 3 {
			wgSettings["reserved"] = routing.Warp.Reserved
		}
		outbounds = append(outbounds, map[string]any{
			"tag":      "warp",
			"protocol": "wireguard",
			"settings": wgSettings,
		})
	}
	root["outbounds"] = outbounds

	rules := []map[string]any{
		{
			"type":        "field",
			"inboundTag":  []string{"api"},
			"outboundTag": "api",
		},
	}
	if routing.BlockPrivateIPs {
		rules = append(rules, map[string]any{
			"type":        "field",
			"ip":          []string{"geoip:private"},
			"outboundTag": "blocked",
		})
	}
	if routing.BlockBitTorrent {
		rules = append(rules, map[string]any{
			"type":        "field",
			"protocol":    []string{"bittorrent"},
			"outboundTag": "blocked",
		})
	}
	if routing.BlockAds {
		rules = append(rules, map[string]any{
			"type":        "field",
			"domain":      []string{"geosite:category-ads-all"},
			"outboundTag": "blocked",
		})
	}
	if len(routing.BlockedDomains) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"domain":      routing.BlockedDomains,
			"outboundTag": "blocked",
		})
	}
	if routing.Warp.Enabled && routing.Warp.PrivateKey != "" && len(routing.Warp.Domains) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"domain":      routing.Warp.Domains,
			"outboundTag": "warp",
		})
	}
	if len(routing.DirectDomains) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"domain":      routing.DirectDomains,
			"outboundTag": "direct",
		})
	}
	if strings.TrimSpace(routing.CustomRulesJSON) != "" {
		var customRules []map[string]any
		if err := json.Unmarshal([]byte(routing.CustomRulesJSON), &customRules); err == nil {
			rules = append(rules, customRules...)
		}
	}

	root["routing"] = map[string]any{
		"domainStrategy": "IPIfNonMatch",
		"rules":          rules,
	}

	return json.MarshalIndent(root, "", "  ")
}

func buildInboundEntry(ib store.Inbound) (map[string]any, bool) {
	tag := ib.Tag
	if tag == "" {
		tag = fmt.Sprintf("inbound-%d", ib.Port)
	}
	entry := map[string]any{
		"port":     ib.Port,
		"protocol": ib.Protocol,
		"tag":      tag,
	}
	if ib.Listen != "" {
		entry["listen"] = ib.Listen
	}

	var enabledClients []store.Client
	for _, c := range ib.Clients {
		if c.Enable {
			enabledClients = append(enabledClients, c)
		}
	}

	switch ib.Protocol {
	case "vless":
		clients := make([]map[string]any, 0, len(enabledClients))
		allowVision := ib.Stream.Network == "tcp" && (ib.Stream.Security == "tls" || ib.Stream.Security == "reality") && ib.Stream.TCPHeaderType != "http"
		for _, c := range enabledClients {
			cm := map[string]any{
				"id":    c.UUID,
				"email": c.Email,
				"level": 0,
			}
			if c.Flow != "" && allowVision {
				cm["flow"] = c.Flow
			}
			clients = append(clients, cm)
		}
		dec := ib.ProtocolSettings.Decryption
		if dec == "" {
			dec = "none"
		}
		sett := map[string]any{
			"clients":    clients,
			"decryption": dec,
		}
		if len(ib.ProtocolSettings.Fallbacks) > 0 {
			sett["fallbacks"] = ib.ProtocolSettings.Fallbacks
		}
		entry["settings"] = sett
		entry["streamSettings"] = buildStreamSettings(ib.Stream)

	case "vmess":
		clients := make([]map[string]any, 0, len(enabledClients))
		for _, c := range enabledClients {
			clients = append(clients, map[string]any{
				"id":      c.UUID,
				"email":   c.Email,
				"alterId": 0,
				"level":   0,
			})
		}
		entry["settings"] = map[string]any{"clients": clients}
		entry["streamSettings"] = buildStreamSettings(ib.Stream)

	case "trojan":
		clients := make([]map[string]any, 0, len(enabledClients))
		for _, c := range enabledClients {
			pw := c.Password
			if pw == "" {
				pw = c.UUID
			}
			clients = append(clients, map[string]any{
				"password": pw,
				"email":    c.Email,
				"level":    0,
			})
		}
		sett := map[string]any{"clients": clients}
		if len(ib.ProtocolSettings.Fallbacks) > 0 {
			sett["fallbacks"] = ib.ProtocolSettings.Fallbacks
		}
		entry["settings"] = sett
		entry["streamSettings"] = buildStreamSettings(ib.Stream)

	case "shadowsocks":
		method := ib.ProtocolSettings.Method
		if method == "" {
			method = "chacha20-ietf-poly1305"
		}
		network := ib.ProtocolSettings.Network
		if network == "" {
			network = "tcp,udp"
		}
		clients := make([]map[string]any, 0, len(enabledClients))
		for _, c := range enabledClients {
			pw := c.Password
			if pw == "" {
				pw = c.UUID
			}
			cm := map[string]any{
				"password": pw,
				"email":    c.Email,
				"level":    0,
			}
			if !strings.HasPrefix(method, "2022-") {
				cm["method"] = method
			}
			clients = append(clients, cm)
		}
		sett := map[string]any{
			"method":  method,
			"network": network,
		}
		if ib.ProtocolSettings.Password != "" {
			sett["password"] = ib.ProtocolSettings.Password
		}
		if len(clients) > 0 {
			sett["clients"] = clients
		}
		entry["settings"] = sett
		entry["streamSettings"] = buildStreamSettings(ib.Stream)

	case "mixed":
		sett := map[string]any{
			"udp": true,
		}
		if len(enabledClients) > 0 || ib.ProtocolSettings.Auth == "password" {
			accounts := make([]map[string]any, 0, len(enabledClients))
			for _, c := range enabledClients {
				accounts = append(accounts, map[string]any{
					"user": c.UUID,
					"pass": c.Password,
				})
			}
			sett["auth"] = "password"
			sett["accounts"] = accounts
		} else {
			sett["auth"] = "noauth"
		}
		entry["settings"] = sett

	case "dokodemo-door":
		if ib.ProtocolSettings.TargetAddress == "" || ib.ProtocolSettings.TargetPort <= 0 {
			return nil, false
		}
		entry["settings"] = map[string]any{
			"address":        ib.ProtocolSettings.TargetAddress,
			"port":           ib.ProtocolSettings.TargetPort,
			"network":        "tcp,udp",
			"followRedirect": ib.ProtocolSettings.FollowRedirect,
		}

	case "wireguard":
		if ib.ProtocolSettings.WGSecretKey == "" {
			return nil, false
		}
		mtu := ib.ProtocolSettings.WGMTU
		if mtu <= 0 {
			mtu = 1420
		}
		peers := make([]map[string]any, 0, len(ib.ProtocolSettings.WGPeers))
		for _, p := range ib.ProtocolSettings.WGPeers {
			pm := map[string]any{
				"publicKey":  p.PublicKey,
				"allowedIPs": p.AllowedIPs,
			}
			if p.PreSharedKey != "" {
				pm["preSharedKey"] = p.PreSharedKey
			}
			peers = append(peers, pm)
		}
		entry["settings"] = map[string]any{
			"secretKey": ib.ProtocolSettings.WGSecretKey,
			"mtu":       mtu,
			"peers":     peers,
		}

	default:
		return nil, false
	}

	destOverride := ib.Sniffing.DestOverride
	if len(destOverride) == 0 {
		destOverride = []string{"http", "tls", "quic", "fakedns"}
	}
	entry["sniffing"] = map[string]any{
		"enabled":      ib.Sniffing.Enabled,
		"destOverride": destOverride,
		"metadataOnly": ib.Sniffing.MetadataOnly,
		"routeOnly":    ib.Sniffing.RouteOnly,
	}

	return entry, true
}

func buildStreamSettings(st store.StreamSettings) map[string]any {
	netType := st.Network
	if netType == "" {
		netType = "tcp"
	}
	secType := st.Security
	if secType == "" {
		secType = "none"
	}
	out := map[string]any{
		"network":  netType,
		"security": secType,
	}

	switch netType {
	case "tcp":
		if st.TCPHeaderType == "http" {
			path := st.TCPPath
			if path == "" {
				path = "/"
			}
			headers := map[string]any{
				"User-Agent": []string{
					"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
				},
				"Accept-Encoding": []string{"gzip, deflate"},
				"Connection":      []string{"keep-alive"},
				"Pragma":          "no-cache",
			}
			if st.TCPHost != "" {
				headers["Host"] = strings.Split(st.TCPHost, ",")
			}
			out["tcpSettings"] = map[string]any{
				"header": map[string]any{
					"type": "http",
					"request": map[string]any{
						"version": "1.1",
						"method":  "GET",
						"path":    []string{path},
						"headers": headers,
					},
				},
			}
		} else {
			out["tcpSettings"] = map[string]any{
				"header": map[string]any{"type": "none"},
			}
		}

	case "ws":
		path := st.WSPath
		if path == "" {
			path = "/"
		}
		ws := map[string]any{"path": path}
		if st.WSHost != "" {
			ws["host"] = st.WSHost
		}
		out["wsSettings"] = ws

	case "grpc":
		out["grpcSettings"] = map[string]any{
			"serviceName": st.GRPCServiceName,
			"multiMode":   st.GRPCMultiMode,
		}

	case "httpupgrade":
		path := st.HTTPUpgradePath
		if path == "" {
			path = "/"
		}
		hu := map[string]any{"path": path}
		if st.HTTPUpgradeHost != "" {
			hu["host"] = st.HTTPUpgradeHost
		}
		out["httpupgradeSettings"] = hu

	case "xhttp":
		path := st.XHTTPPath
		if path == "" {
			path = "/"
		}
		mode := st.XHTTPMode
		if mode == "" {
			mode = "auto"
		}
		xh := map[string]any{
			"path": path,
			"mode": mode,
		}
		if st.XHTTPHost != "" {
			xh["host"] = st.XHTTPHost
		}
		out["xhttpSettings"] = xh
	}

	switch secType {
	case "tls":
		tlsObj := map[string]any{}
		if st.TLSServerName != "" {
			tlsObj["serverName"] = st.TLSServerName
		}
		if len(st.TLSALPN) > 0 {
			tlsObj["alpn"] = st.TLSALPN
		} else {
			tlsObj["alpn"] = []string{"h2", "http/1.1"}
		}
		if st.TLSCertFile != "" && st.TLSKeyFile != "" {
			tlsObj["certificates"] = []map[string]any{
				{
					"certificateFile": st.TLSCertFile,
					"keyFile":         st.TLSKeyFile,
				},
			}
		}
		out["tlsSettings"] = tlsObj

	case "reality":
		dest := st.RealityDest
		if dest == "" {
			dest = "www.microsoft.com:443"
		}
		sNames := st.RealityServerNames
		if len(sNames) == 0 {
			sNames = []string{"www.microsoft.com"}
		}
		sIds := st.RealityShortIds
		if len(sIds) == 0 {
			sIds = []string{""}
		}
		out["realitySettings"] = map[string]any{
			"show":        false,
			"dest":        dest,
			"xver":        0,
			"serverNames": sNames,
			"privateKey":  st.RealityPrivateKey,
			"shortIds":    sIds,
		}
	}

	return out
}

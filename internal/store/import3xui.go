package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

type ImportSummary struct {
	InboundsImported int `json:"inboundsImported"`
	InboundsSkipped  int `json:"inboundsSkipped"`
	ClientsImported  int `json:"clientsImported"`
	ClientsSkipped   int `json:"clientsSkipped"`
}

// ImportFrom3XUI reads a 3x-ui / x-ui SQLite database file (x-ui.db) in read-only mode
// and imports all inbounds, TLS/Reality/WS/gRPC stream settings, clients, and byte counters.
func (s *Store) ImportFrom3XUI(srcDBPath string) (ImportSummary, error) {
	var summary ImportSummary
	dsn := fmt.Sprintf("file:%s?mode=ro", srcDBPath)
	src, err := sql.Open("sqlite", dsn)
	if err != nil {
		return summary, err
	}
	defer src.Close()

	// Load client_traffics lookup map if present
	type trafficRec struct {
		Up     int64
		Down   int64
		Total  int64
		Expiry int64
		Enable bool
	}
	trMap := make(map[string]trafficRec)
	trRows, err := src.Query(`SELECT email, enable, up, down, expiry_time, total FROM client_traffics`)
	if err == nil {
		for trRows.Next() {
			var em string
			var en int
			var up, down, exp, tot int64
			if err := trRows.Scan(&em, &en, &up, &down, &exp, &tot); err == nil && em != "" {
				trMap[em] = trafficRec{Up: up, Down: down, Total: tot, Expiry: exp, Enable: en != 0}
			}
		}
		trRows.Close()
	}

	rows, err := src.Query(`
		SELECT up, down, total, remark, enable, expiry_time, listen, port, protocol, settings, stream_settings, sniffing
		FROM inbounds`)
	if err != nil {
		return summary, fmt.Errorf("failed reading 3x-ui inbounds table: %w", err)
	}
	defer rows.Close()

	existingInbounds, _ := s.ListInbounds()
	usedPorts := make(map[int]bool)
	usedEmails := make(map[string]bool)
	for _, eib := range existingInbounds {
		usedPorts[eib.Port] = true
		for _, c := range eib.Clients {
			usedEmails[strings.ToLower(c.Email)] = true
		}
	}

	for rows.Next() {
		var up, down, total, expiry int64
		var remark, listen, protocol, settingsRaw, streamRaw, sniffRaw string
		var enableInt, port int
		if err := rows.Scan(&up, &down, &total, &remark, &enableInt, &expiry, &listen, &port, &protocol, &settingsRaw, &streamRaw, &sniffRaw); err != nil {
			continue
		}
		if usedPorts[port] {
			summary.InboundsSkipped++
			continue
		}

		ib := Inbound{
			Remark:     remark,
			Enable:     enableInt != 0,
			Listen:     listen,
			Port:       port,
			Protocol:   protocol,
			Tag:        fmt.Sprintf("inbound-%d", port),
			UpBytes:    up,
			DownBytes:  down,
			TotalBytes: total,
			ExpiryTime: expiry,
			Stream:     parse3XUIStream(streamRaw),
			Sniffing:   parse3XUISniffing(sniffRaw),
		}

		protoSettings, clients := parse3XUIProtocolAndClients(protocol, settingsRaw)
		ib.ProtocolSettings = protoSettings

		var validClients []Client
		for _, c := range clients {
			key := strings.ToLower(c.Email)
			if c.Email == "" || usedEmails[key] {
				summary.ClientsSkipped++
				continue
			}
			if tr, ok := trMap[c.Email]; ok {
				c.UpBytes = tr.Up
				c.DownBytes = tr.Down
				if c.TotalBytes == 0 {
					c.TotalBytes = tr.Total
				}
				if c.ExpiryTime == 0 {
					c.ExpiryTime = tr.Expiry
				}
			}
			usedEmails[key] = true
			validClients = append(validClients, c)
		}
		ib.Clients = validClients

		if err := s.CreateInbound(&ib); err != nil {
			summary.InboundsSkipped++
			continue
		}
		usedPorts[port] = true
		summary.InboundsImported++
		summary.ClientsImported += len(validClients)
	}
	return summary, nil
}

func parse3XUIStream(raw string) StreamSettings {
	st := StreamSettings{Network: "tcp", Security: "none"}
	if strings.TrimSpace(raw) == "" {
		return st
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return st
	}
	st.Network = strVal(m["network"], "tcp")
	st.Security = strVal(m["security"], "none")

	if ext, ok := m["externalProxy"].([]any); ok && len(ext) > 0 {
		if first, ok := ext[0].(map[string]any); ok {
			st.ExternalHost = strVal(first["dest"], "")
			st.ExternalPort = intVal(first["port"], 0)
		}
	}

	if tcp, ok := m["tcpSettings"].(map[string]any); ok {
		if hdr, ok := tcp["header"].(map[string]any); ok {
			st.TCPHeaderType = strVal(hdr["type"], "none")
			if req, ok := hdr["request"].(map[string]any); ok {
				st.TCPPath = firstSliceStr(req["path"], "/")
				if hdrs, ok := req["headers"].(map[string]any); ok {
					st.TCPHost = firstSliceStr(hdrs["Host"], "")
				}
			}
		}
	}
	if ws, ok := m["wsSettings"].(map[string]any); ok {
		st.WSPath = strVal(ws["path"], "/")
		st.WSHost = strVal(ws["host"], "")
		if st.WSHost == "" {
			if hdrs, ok := ws["headers"].(map[string]any); ok {
				st.WSHost = strVal(hdrs["Host"], "")
			}
		}
	}
	if gr, ok := m["grpcSettings"].(map[string]any); ok {
		st.GRPCServiceName = strVal(gr["serviceName"], "")
		st.GRPCMultiMode, _ = gr["multiMode"].(bool)
	}
	if hu, ok := m["httpupgradeSettings"].(map[string]any); ok {
		st.HTTPUpgradePath = strVal(hu["path"], "/")
		st.HTTPUpgradeHost = strVal(hu["host"], "")
	}
	if xh, ok := m["xhttpSettings"].(map[string]any); ok {
		st.XHTTPPath = strVal(xh["path"], "/")
		st.XHTTPHost = strVal(xh["host"], "")
		st.XHTTPMode = strVal(xh["mode"], "auto")
	}
	if tls, ok := m["tlsSettings"].(map[string]any); ok {
		st.TLSServerName = strVal(tls["serverName"], "")
		st.TLSALPN = strSlice(tls["alpn"])
		if certs, ok := tls["certificates"].([]any); ok && len(certs) > 0 {
			if c0, ok := certs[0].(map[string]any); ok {
				st.TLSCertFile = strVal(c0["certificateFile"], "")
				st.TLSKeyFile = strVal(c0["keyFile"], "")
			}
		}
		if sett, ok := tls["settings"].(map[string]any); ok {
			st.TLSFingerprint = strVal(sett["fingerprint"], "chrome")
			st.TLSAllowInsecure, _ = sett["allowInsecure"].(bool)
		}
	}
	if rl, ok := m["realitySettings"].(map[string]any); ok {
		st.RealityDest = strVal(rl["dest"], "")
		if st.RealityDest == "" {
			st.RealityDest = strVal(rl["target"], "")
		}
		st.RealityServerNames = strSlice(rl["serverNames"])
		st.RealityPrivateKey = strVal(rl["privateKey"], "")
		st.RealityShortIds = strSlice(rl["shortIds"])
		if sett, ok := rl["settings"].(map[string]any); ok {
			st.RealityPublicKey = strVal(sett["publicKey"], "")
			st.RealityFingerprint = strVal(sett["fingerprint"], "chrome")
			st.RealitySpiderX = strVal(sett["spiderX"], "/")
		}
	}
	return st
}

func parse3XUISniffing(raw string) SniffingSettings {
	sn := SniffingSettings{
		Enabled:      true,
		DestOverride: []string{"http", "tls", "quic", "fakedns"},
	}
	if strings.TrimSpace(raw) == "" {
		return sn
	}
	_ = json.Unmarshal([]byte(raw), &sn)
	if len(sn.DestOverride) == 0 {
		sn.DestOverride = []string{"http", "tls", "quic", "fakedns"}
	}
	return sn
}

func parse3XUIProtocolAndClients(protocol, raw string) (ProtocolSettings, []Client) {
	var ps ProtocolSettings
	var clients []Client
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return ps, clients
	}
	ps.Decryption = strVal(m["decryption"], "none")
	ps.Method = strVal(m["method"], "")
	ps.Password = strVal(m["password"], "")
	ps.Network = strVal(m["network"], "tcp,udp")
	ps.Auth = strVal(m["auth"], "")
	ps.UDP, _ = m["udp"].(bool)
	ps.TargetAddress = strVal(m["address"], "")
	ps.TargetPort = intVal(m["port"], 0)
	ps.WGSecretKey = strVal(m["secretKey"], "")
	ps.WGMTU = intVal(m["mtu"], 1420)

	if arr, ok := m["clients"].([]any); ok {
		for _, item := range arr {
			cm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			en := true
			if v, exists := cm["enable"]; exists {
				if b, ok := v.(bool); ok {
					en = b
				}
			}
			c := Client{
				Email:      strVal(cm["email"], ""),
				UUID:       strVal(cm["id"], ""),
				Password:   strVal(cm["password"], ""),
				Flow:       strVal(cm["flow"], ""),
				Enable:     en,
				LimitIP:    intVal(cm["limitIp"], 0),
				TotalBytes: int64Val(cm["totalGB"], 0),
				ExpiryTime: int64Val(cm["expiryTime"], 0),
				ResetDays:  intVal(cm["reset"], 0),
				SubID:      strVal(cm["subId"], ""),
				TgID:       fmt.Sprintf("%v", cm["tgId"]),
				Comment:    strVal(cm["comment"], ""),
			}
			if c.TgID == "<nil>" || c.TgID == "0" {
				c.TgID = ""
			}
			if protocol == "trojan" || protocol == "shadowsocks" {
				if c.UUID == "" {
					c.UUID = c.Password
				}
			}
			clients = append(clients, c)
		}
	}
	return ps, clients
}

func strVal(v any, def string) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return def
}

func intVal(v any, def int) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	}
	return def
}

func int64Val(v any, def int64) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	}
	return def
}

func strSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, x := range arr {
		if s, ok := x.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func firstSliceStr(v any, def string) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		if len(t) > 0 {
			if s, ok := t[0].(string); ok {
				return s
			}
		}
	}
	return def
}

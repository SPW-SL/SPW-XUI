package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SPW-SL/SPW-XUI/internal/activity"
	"github.com/SPW-SL/SPW-XUI/internal/config"
	"github.com/SPW-SL/SPW-XUI/internal/store"
	"github.com/SPW-SL/SPW-XUI/internal/xray"
)

func TestFullPanelAPIFlow(t *testing.T) {
	dir := t.TempDir()
	paths := config.Paths{
		DataDir:       dir,
		BinDir:        filepath.Join(dir, "bin"),
		LogDir:        filepath.Join(dir, "logs"),
		CertDir:       filepath.Join(dir, "certs"),
		DBPath:        filepath.Join(dir, "spw-ui.db"),
		XrayBin:       filepath.Join(dir, "bin", "xray"),
		XrayConfig:    filepath.Join(dir, "bin", "config.json"),
		XrayAccessLog: filepath.Join(dir, "logs", "access.log"),
		XrayErrorLog:  filepath.Join(dir, "logs", "error.log"),
	}

	st, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	xm := xray.NewManager(paths, st)
	tr := activity.NewTracker(st, paths.XrayAccessLog)
	srv := NewServer(paths, st, xm, tr)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// 1. Unauthenticated request to /api/dashboard must return 401
	resp, err := client.Get(ts.URL + "/api/dashboard")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 before login, got %v err=%v", resp, err)
	}

	// 2. Login with default admin/admin
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "admin"})
	resp, err = client.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %v err=%v", resp, err)
	}

	// 3. Generate Reality keys via API
	resp, err = client.Post(ts.URL+"/api/tools/reality-keys", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("reality-keys failed: %v", err)
	}
	var rKeys map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&rKeys)
	resp.Body.Close()

	// 4. Create VLESS + Reality Inbound with 1 client
	ibPayload, _ := json.Marshal(map[string]any{
		"remark":   "VIP Reality",
		"enable":   true,
		"port":     443,
		"protocol": "vless",
		"stream": map[string]any{
			"network":            "tcp",
			"security":           "reality",
			"realityDest":        "www.microsoft.com:443",
			"realityServerNames": []string{"www.microsoft.com"},
			"realityPrivateKey":  rKeys["privateKey"],
			"realityPublicKey":   rKeys["publicKey"],
			"realityShortIds":    []string{rKeys["shortId"]},
		},
		"sniffing": map[string]any{"enabled": true},
		"clients": []map[string]any{
			{
				"email":  "spw_vip",
				"uuid":   "11111111-2222-3333-4444-555555555555",
				"flow":   "xtls-rprx-vision",
				"enable": true,
				"subId":  "mysubtoken",
			},
		},
	})
	resp, err = client.Post(ts.URL+"/api/inbounds", "application/json", bytes.NewReader(ibPayload))
	if err != nil || resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("create inbound failed: status=%d body=%s", resp.StatusCode, string(b))
	}
	resp.Body.Close()

	// 5. Verify offline SVG QR code generation
	resp, err = client.Get(ts.URL + "/api/qr?text=vless://test")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("qr failed: %v", err)
	}
	svgBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(svgBytes), "<svg") {
		t.Fatalf("expected SVG QR output, got %s", string(svgBytes))
	}

	// 6. Verify public subscription endpoints (Base64, Clash Meta YAML, Sing-box JSON)
	unauthClient := &http.Client{}
	for _, tc := range []struct {
		query string
		want  string
	}{
		{"?raw=1", ""},
		{"?format=clash", "proxies:"},
		{"?format=singbox", `"outbounds"`},
	} {
		r2, err := unauthClient.Get(ts.URL + "/sub/mysubtoken" + tc.query)
		if err != nil || r2.StatusCode != http.StatusOK {
			t.Fatalf("sub %s failed: %v", tc.query, err)
		}
		body, _ := io.ReadAll(r2.Body)
		r2.Body.Close()
		if len(body) == 0 || (tc.want != "" && !strings.Contains(string(body), tc.want)) {
			t.Fatalf("sub %s unexpected body: %s", tc.query, string(body))
		}
	}
}

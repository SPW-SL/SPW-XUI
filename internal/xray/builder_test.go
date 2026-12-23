package xray

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SPW-SL/SPW-XUI/internal/config"
	"github.com/SPW-SL/SPW-XUI/internal/store"
)

func TestBuildConfigVLESSRealityAndWARP(t *testing.T) {
	paths := config.Paths{
		XrayAccessLog: "/var/log/spw-ui/access.log",
		XrayErrorLog:  "/var/log/spw-ui/error.log",
	}
	inbounds := []store.Inbound{
		{
			ID:       1,
			Remark:   "Reality 443",
			Enable:   true,
			Port:     443,
			Protocol: "vless",
			Tag:      "inbound-443",
			Stream: store.StreamSettings{
				Network:            "tcp",
				Security:           "reality",
				RealityDest:        "www.microsoft.com:443",
				RealityServerNames: []string{"www.microsoft.com"},
				RealityPrivateKey:  "priv_key_test",
				RealityShortIds:    []string{"1a2b3c4d"},
			},
			Sniffing: store.SniffingSettings{Enabled: true},
			Clients: []store.Client{
				{
					Email:  "spw",
					UUID:   "11111111-2222-3333-4444-555555555555",
					Flow:   "xtls-rprx-vision",
					Enable: true,
				},
			},
		},
	}
	rc := store.DefaultRoutingConfig()
	rc.BlockAds = true
	rc.Warp.Enabled = true
	rc.Warp.PrivateKey = "warp_priv_key"

	raw, err := BuildConfig(paths, inbounds, rc)
	if err != nil {
		t.Fatalf("BuildConfig error: %v", err)
	}
	s := string(raw)
	for _, must := range []string{"realitySettings", "xtls-rprx-vision", "geosite:category-ads-all", `"tag": "warp"`} {
		if !strings.Contains(s, must) {
			t.Fatalf("expected config to contain %q, got:\n%s", must, s)
		}
	}
	var valid map[string]any
	if err := json.Unmarshal(raw, &valid); err != nil {
		t.Fatalf("invalid json output: %v", err)
	}
}

func TestParseStatsJSON(t *testing.T) {
	sample := []byte(`{
		"stat": [
			{"name": "user>>>spw>>>traffic>>>uplink", "value": "1024"},
			{"name": "user>>>spw>>>traffic>>>downlink", "value": 4096},
			{"name": "inbound>>>inbound-443>>>traffic>>>downlink", "value": "8192"}
		]
	}`)
	d, err := ParseStatsJSON(sample)
	if err != nil {
		t.Fatalf("ParseStatsJSON failed: %v", err)
	}
	if d.ClientUp["spw"] != 1024 || d.ClientDown["spw"] != 4096 || d.InboundDown["inbound-443"] != 8192 {
		t.Fatalf("unexpected delta: %+v", d)
	}
}

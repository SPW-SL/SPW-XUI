package sub

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SPW-SL/SPW-XUI/internal/store"
)

func TestShareLinksAndSubFormats(t *testing.T) {
	ib := store.Inbound{
		Remark:   "D Zoom",
		Enable:   true,
		Port:     443,
		Protocol: "vless",
		Stream: store.StreamSettings{
			Network:            "tcp",
			Security:           "reality",
			RealityServerNames: []string{"zoom.us"},
			RealityPublicKey:   "pubkey_abc",
			RealityShortIds:    []string{"deadbeef"},
			RealityFingerprint: "chrome",
		},
	}
	c := store.Client{
		Email:  "spw",
		UUID:   "11111111-2222-3333-4444-555555555555",
		Flow:   "xtls-rprx-vision",
		Enable: true,
		SubID:  "sub1",
	}

	uri := BuildShareURI(ib, c, "store.errorsudo.dev")
	if !strings.HasPrefix(uri, "vless://11111111-2222-3333-4444-555555555555@store.errorsudo.dev:443?") {
		t.Fatalf("unexpected vless URI: %s", uri)
	}
	if !strings.Contains(uri, "pbk=pubkey_abc") || !strings.Contains(uri, "sni=zoom.us") {
		t.Fatalf("missing reality params in URI: %s", uri)
	}

	pairs := []Pair{{Client: c, Inbound: ib}}
	clash := BuildClashMetaYAML(pairs, "store.errorsudo.dev")
	if !strings.Contains(clash, "reality-opts:") || !strings.Contains(clash, "public-key: \"pubkey_abc\"") {
		t.Fatalf("invalid clash output:\n%s", clash)
	}

	sbJSON := BuildSingBoxJSON(pairs, "store.errorsudo.dev")
	var parsed map[string]any
	if err := json.Unmarshal([]byte(sbJSON), &parsed); err != nil {
		t.Fatalf("invalid sing-box json: %v\n%s", err, sbJSON)
	}
}

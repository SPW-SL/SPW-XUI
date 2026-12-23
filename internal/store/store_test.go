package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestStoreCRUDAndQuotaEnforcement(t *testing.T) {
	dbFile := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(dbFile)
	if err != nil {
		t.Fatalf("Open store failed: %v", err)
	}
	defer st.Close()

	ib := Inbound{
		Remark:   "D Zoom VLESS",
		Enable:   true,
		Port:     443,
		Protocol: "vless",
		Stream: StreamSettings{
			Network:  "ws",
			Security: "tls",
			WSPath:   "/zoom",
			WSHost:   "zoom.us",
		},
		Sniffing: SniffingSettings{Enabled: true},
		Clients: []Client{
			{
				Email:      "spw_test",
				Enable:     true,
				TotalBytes: 1000,
				ExpiryTime: -86400000, // -1 day Start-on-First-Use!
			},
		},
	}
	if err := st.CreateInbound(&ib); err != nil {
		t.Fatalf("CreateInbound failed: %v", err)
	}

	list, err := st.ListInbounds()
	if err != nil || len(list) != 1 || len(list[0].Clients) != 1 {
		t.Fatalf("unexpected ListInbounds: err=%v len=%d", err, len(list))
	}

	// Send 500 bytes -> should activate negative Start-on-First-Use expiry to positive future timestamp
	reload, depleted, err := st.ApplyTrafficAndEnforceQuotas(TrafficDelta{
		ClientUp:   map[string]int64{"spw_test": 200},
		ClientDown: map[string]int64{"spw_test": 300},
	})
	if err != nil {
		t.Fatalf("ApplyTraffic error: %v", err)
	}
	if reload || len(depleted) != 0 {
		t.Fatalf("client should still be active at 500/1000 bytes")
	}

	cList, _ := st.ListClientsByInbound(ib.ID)
	if cList[0].ExpiryTime <= 0 {
		t.Fatalf("expected negative Start-on-First-Use expiry to become positive, got %d", cList[0].ExpiryTime)
	}

	// Send another 600 bytes -> total 1100 >= 1000 quota -> should auto-disable client & trigger Xray reload!
	reload, depleted, err = st.ApplyTrafficAndEnforceQuotas(TrafficDelta{
		ClientDown: map[string]int64{"spw_test": 600},
	})
	if err != nil {
		t.Fatalf("ApplyTraffic 2 error: %v", err)
	}
	if !reload || len(depleted) != 1 || depleted[0] != "spw_test" {
		t.Fatalf("expected spw_test to be auto-disabled on quota limit, reload=%v depleted=%v", reload, depleted)
	}
}

func TestImportFrom3XUI(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "x-ui.db")
	legacyDB, err := sql.Open("sqlite", legacyPath)
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	_, err = legacyDB.Exec(`
		CREATE TABLE inbounds (
			id INTEGER PRIMARY KEY, up INTEGER, down INTEGER, total INTEGER,
			remark TEXT, enable INTEGER, expiry_time INTEGER, listen TEXT,
			port INTEGER, protocol TEXT, settings TEXT, stream_settings TEXT, sniffing TEXT
		);
		CREATE TABLE client_traffics (
			id INTEGER PRIMARY KEY, inbound_id INTEGER, enable INTEGER,
			email TEXT, up INTEGER, down INTEGER, expiry_time INTEGER, total INTEGER
		);
		INSERT INTO inbounds VALUES (
			1, 100, 200, 0, 'Legacy Reality', 1, 0, '', 8443, 'vless',
			'{"clients":[{"id":"11111111-2222-3333-4444-555555555555","email":"sakila","flow":"xtls-rprx-vision","enable":true,"subId":"sub123"}],"decryption":"none"}',
			'{"network":"tcp","security":"reality","realitySettings":{"dest":"www.microsoft.com:443","serverNames":["www.microsoft.com"],"privateKey":"priv123","shortIds":["abcd"],"settings":{"publicKey":"pub123","fingerprint":"chrome"}}}',
			'{"enabled":true,"destOverride":["http","tls","quic"]}'
		);
		INSERT INTO client_traffics VALUES (1, 1, 1, 'sakila', 1024, 2048, 0, 0);
	`)
	if err != nil {
		t.Fatalf("seed legacy 3x-ui db: %v", err)
	}
	legacyDB.Close()

	st, err := Open(filepath.Join(dir, "spw-ui.db"))
	if err != nil {
		t.Fatalf("open spw-ui db: %v", err)
	}
	defer st.Close()

	sum, err := st.ImportFrom3XUI(legacyPath)
	if err != nil {
		t.Fatalf("ImportFrom3XUI failed: %v", err)
	}
	if sum.InboundsImported != 1 || sum.ClientsImported != 1 {
		t.Fatalf("unexpected import summary: %+v", sum)
	}
	inbounds, _ := st.ListInbounds()
	if inbounds[0].Stream.Security != "reality" || inbounds[0].Clients[0].DownBytes != 2048 {
		t.Fatalf("imported data mismatch: %+v", inbounds[0])
	}
}

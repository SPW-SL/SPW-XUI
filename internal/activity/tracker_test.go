package activity

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/SPW-SL/SPW-XUI/internal/store"
)

func TestSNICorrelationAndOnlineIPs(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "spw.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer st.Close()

	tr := NewTracker(st, filepath.Join(dir, "access.log"))
	now := time.Now().UTC()
	dt := now.Format("2006/01/02 15:04:05")

	sample := fmt.Sprintf(
		"%s.100000 UDP:94.140.14.14:53 cache HIT: graph.facebook.com. -> [57.144.238.141]\n"+
			"%s.100040 from 172.68.91.182:10324 accepted tcp:157.240.13.14:443 email: spw A\n"+
			"%s.250000 from 104.22.222.48:10522 accepted tcp:www.youtube.com:443 [inbound-443 -> direct] email: Dasun\n",
		dt, dt, dt,
	)

	tr.IngestBytes([]byte(sample))

	ov, err := tr.QueryOverview(24, "", "", "", true, 50)
	if err != nil {
		t.Fatalf("QueryOverview: %v", err)
	}
	if len(ov.Clients) != 2 {
		t.Fatalf("expected 2 clients (including space in 'spw A'), got %+v", ov.Clients)
	}
	foundFB := false
	for _, d := range ov.TopDomains {
		if d.RootDomain == "facebook.com" {
			foundFB = true
		}
	}
	if !foundFB {
		t.Fatalf("expected microsecond SNI DNS correlation to resolve 157.240.13.14 -> facebook.com, got %+v", ov.TopDomains)
	}
	online := tr.GetOnlineIPs()
	if len(online["spw A"]) != 1 || online["spw A"][0] != "172.68.91.182" {
		t.Fatalf("expected active IP for 'spw A', got %+v", online)
	}
}

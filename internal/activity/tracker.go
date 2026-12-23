package activity

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SPW-SL/SPW-XUI/internal/store"
)

var (
	dnsLineRe = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\.(\d+)\s+\S+\s+(?:cache HIT|got answer):\s+([A-Za-z0-9._-]+?)\.?\s*->\s*\[([^\]]*)\]`)
	connLineRe = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\.(\d+)\s+from\s+(?:tcp:|udp:)?(\S+)\s+(accepted|rejected)\s+(\S+)(?:\s+\[([^\]]+)\])?(?:\s+email:\s*(.+?))?\s*$`)
)

var compoundSLDs = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"ac.lk": true, "gov.lk": true, "edu.lk": true, "org.lk": true, "com.lk": true,
	"co.in": true, "net.in": true, "org.in": true,
	"com.sg": true, "co.jp": true, "com.br": true, "co.nz": true,
}

var noiseHosts = map[string]bool{
	"mtalk.google.com": true, "alt1-mtalk.google.com": true, "alt2-mtalk.google.com": true,
	"chrome.cloudflare-dns.com": true, "cloudflare-dns.com": true, "dns.google": true,
	"dns.adguard-dns.com": true, "connectivitycheck.gstatic.com": true, "www.gstatic.com": true,
	"clients1.google.com": true, "clients2.google.com": true, "clients3.google.com": true,
	"msftconnecttest.com": true, "captive.apple.com": true,
	"1.1.1.1": true, "1.0.0.1": true, "8.8.8.8": true, "8.8.4.4": true, "9.9.9.9": true, "94.140.14.14": true,
}

type LiveEvent struct {
	Timestamp  int64  `json:"ts"`
	Client     string `json:"client"`
	Host       string `json:"host"`
	RootDomain string `json:"rootDomain"`
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`
	Action     string `json:"action"`
	InboundTag string `json:"inboundTag"`
	ClientIP   string `json:"clientIp"`
	DestIP     string `json:"destIp"`
	IsNoise    bool   `json:"isNoise"`
}

type VisitRecord struct {
	BucketTS   int64  `json:"bucketTs"`
	Client     string `json:"client"`
	Host       string `json:"host"`
	RootDomain string `json:"rootDomain"`
	DestPort   int    `json:"destPort"`
	Action     string `json:"action"`
	Protocol   string `json:"protocol"`
	InboundTag string `json:"inboundTag"`
	ClientIP   string `json:"clientIp"`
	DestIP     string `json:"destIp"`
	SampleURL  string `json:"sampleUrl"`
	IsNoise    bool   `json:"isNoise"`
	Hits       int    `json:"hits"`
	FirstTS    int64  `json:"firstTs"`
	LastTS     int64  `json:"lastTs"`
}

type ClientSummary struct {
	Client      string   `json:"client"`
	UniqueSites int      `json:"uniqueSites"`
	TotalHits   int      `json:"totalHits"`
	BlockedHits int      `json:"blockedHits"`
	LastSeen    int64    `json:"lastSeen"`
	LastIP      string   `json:"lastIp"`
	OnlineIPs   []string `json:"onlineIps"`
}

type DomainRank struct {
	RootDomain    string `json:"rootDomain"`
	TotalHits     int    `json:"totalHits"`
	UniqueClients int    `json:"uniqueClients"`
	BlockedHits   int    `json:"blockedHits"`
	LastSeen      int64  `json:"lastSeen"`
}

type OverviewResponse struct {
	AccessLogBytes int64           `json:"accessLogBytes"`
	StoredBuckets  int64           `json:"storedBuckets"`
	StoredHits     int64           `json:"storedHits"`
	RetentionDays  int             `json:"retentionDays"`
	Clients        []ClientSummary `json:"clients"`
	TopDomains     []DomainRank    `json:"topDomains"`
	History        []VisitRecord   `json:"history"`
	LiveFeed       []LiveEvent     `json:"liveFeed"`
}

type dnsPair struct {
	ts     float64
	domain string
}

type Tracker struct {
	st          *store.Store
	logPath     string
	mu          sync.Mutex
	offset      int64
	ipCache     map[string]string
	lastDNS     *dnsPair
	liveFeed    []LiveEvent
	activeIPs   map[string]map[string]int64 // clientEmail -> ip -> lastSeenUnix
	stopCh      chan struct{}
	lastPruneAt int64
}

func NewTracker(st *store.Store, accessLogPath string) *Tracker {
	off, _ := strconv.ParseInt(st.GetSetting("activity_log_offset", "0"), 10, 64)
	t := &Tracker{
		st:        st,
		logPath:   accessLogPath,
		offset:    off,
		ipCache:   make(map[string]string),
		activeIPs: make(map[string]map[string]int64),
		stopCh:    make(chan struct{}),
	}
	t.loadCachedDNS()
	return t
}

func (t *Tracker) Start() {
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_ = t.PollOnce()
				now := time.Now().Unix()
				if now-t.lastPruneAt > 3600 {
					retain := t.st.GetPanelConfig().ActivityRetainDays
					t.Prune(retain)
					t.lastPruneAt = now
				}
			case <-t.stopCh:
				return
			}
		}
	}()
}

func (t *Tracker) Stop() {
	close(t.stopCh)
}

func (t *Tracker) loadCachedDNS() {
	rows, err := t.st.RawDB().Query(`SELECT ip, domain FROM dns_cache ORDER BY updated_at DESC LIMIT 15000`)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var ip, dom string
		if rows.Scan(&ip, &dom) == nil {
			t.ipCache[ip] = dom
		}
	}
}

func (t *Tracker) Prune(retainDays int) {
	if retainDays <= 0 {
		retainDays = 30
	}
	cutoff := time.Now().Unix() - int64(retainDays)*86400
	dnsCutoff := time.Now().Unix() - 7*86400
	_, _ = t.st.RawDB().Exec(`DELETE FROM activity_visits WHERE last_ts < ?`, cutoff)
	_, _ = t.st.RawDB().Exec(`DELETE FROM dns_cache WHERE updated_at < ?`, dnsCutoff)
}

// GetOnlineIPs returns currently active client IPs seen within the last 3 minutes.
func (t *Tracker) GetOnlineIPs() map[string][]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	cutoff := time.Now().Unix() - 180
	out := make(map[string][]string)
	for client, ipMap := range t.activeIPs {
		for ip, ts := range ipMap {
			if ts < cutoff {
				delete(ipMap, ip)
				continue
			}
			out[client] = append(out[client], ip)
		}
		if len(ipMap) == 0 {
			delete(t.activeIPs, client)
		} else {
			sort.Strings(out[client])
		}
	}
	return out
}

// PollOnce reads newly appended lines from Xray access.log, handles copytruncate, and indexes visits.
func (t *Tracker) PollOnce() error {
	info, err := os.Stat(t.logPath)
	if err != nil {
		return nil
	}

	t.mu.Lock()
	if info.Size() < t.offset {
		// Log was truncated via logrotate copytruncate
		t.offset = 0
	}
	startOffset := t.offset
	t.mu.Unlock()

	if info.Size() == startOffset {
		return nil
	}

	fh, err := os.Open(t.logPath)
	if err != nil {
		return nil
	}
	if _, err := fh.Seek(startOffset, io.SeekStart); err != nil {
		fh.Close()
		return nil
	}

	const maxBatch = 4 * 1024 * 1024
	buf := make([]byte, maxBatch)
	n, _ := fh.Read(buf)
	fh.Close()
	if n <= 0 {
		return nil
	}
	chunk := buf[:n]
	lastNL := bytes.LastIndexByte(chunk, '\n')
	if lastNL == -1 {
		return nil
	}
	complete := chunk[:lastNL+1]
	newOffset := startOffset + int64(len(complete))

	t.IngestBytes(complete)

	t.mu.Lock()
	t.offset = newOffset
	t.mu.Unlock()
	_ = t.st.SetSetting("activity_log_offset", strconv.FormatInt(newOffset, 10))

	// Auto-truncate raw access.log safely in place once it exceeds 25 MiB and is fully indexed
	if newOffset >= info.Size() && info.Size() > 25*1024*1024 {
		if os.Truncate(t.logPath, 0) == nil {
			t.mu.Lock()
			t.offset = 0
			t.mu.Unlock()
			_ = t.st.SetSetting("activity_log_offset", "0")
		}
	}
	return nil
}

type bucketKey struct {
	bucketTS int64
	client   string
	host     string
	port     int
	action   string
}

// IngestBytes parses Xray access.log lines and persists aggregated visits into SQLite.
func (t *Tracker) IngestBytes(raw []byte) {
	lines := strings.Split(string(raw), "\n")
	buckets := make(map[bucketKey]*VisitRecord)
	newDNS := make(map[string]string)

	t.mu.Lock()
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}

		if m := dnsLineRe.FindStringSubmatch(line); m != nil {
			tsF, ok := parseLogTimestamp(m[1], m[2])
			if !ok {
				continue
			}
			dom := strings.TrimSuffix(strings.ToLower(m[3]), ".")
			if dom != "" {
				t.lastDNS = &dnsPair{ts: tsF, domain: dom}
				for _, part := range strings.Split(m[4], ",") {
					ipStr := strings.TrimSpace(part)
					if ipStr != "" && ipStr != "0.0.0.0" && ipStr != "::" {
						t.rememberIPLocked(ipStr, dom)
						newDNS[ipStr] = dom
					}
				}
			}
			continue
		}

		m := connLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		route := m[6]
		srcRaw := m[3]
		targetRaw := m[5]

		if strings.Contains(route, "api -> api") || strings.Contains(targetRaw, "127.0.0.1:62789") || strings.HasPrefix(srcRaw, "127.0.0.1:") {
			continue
		}

		tsF, ok := parseLogTimestamp(m[1], m[2])
		if !ok {
			continue
		}
		tsSec := int64(tsF)

		proto, rawHost, port, sampleURL := parseTargetToken(targetRaw)
		if rawHost == "" {
			continue
		}

		client := strings.TrimSpace(m[7])
		if client == "" {
			client = "(untagged)"
		}
		clientIP := parseSourceIP(srcRaw)

		if client != "(untagged)" && clientIP != "" {
			if t.activeIPs[client] == nil {
				t.activeIPs[client] = make(map[string]int64)
			}
			t.activeIPs[client][clientIP] = tsSec
		}

		inboundTag, outboundTag := parseRouteTags(route)
		action := "accepted"
		if m[4] == "rejected" || outboundTag == "blocked" || outboundTag == "blackhole" || outboundTag == "block" {
			action = "blocked"
		}

		destIP := ""
		resolvedHost := rawHost
		if isIP(rawHost) {
			destIP = rawHost
			if cached, exists := t.ipCache[rawHost]; exists && port != 53 && port != 853 {
				resolvedHost = cached
			} else if t.lastDNS != nil && port != 53 && port != 853 && (tsF-t.lastDNS.ts) >= 0 && (tsF-t.lastDNS.ts) <= 0.015 {
				resolvedHost = t.lastDNS.domain
				t.rememberIPLocked(rawHost, resolvedHost)
				newDNS[rawHost] = resolvedHost
			}
		}
		t.lastDNS = nil

		rootDom := ExtractRootDomain(resolvedHost)
		noise := isNoiseTraffic(resolvedHost, destIP, port)
		bTS := (tsSec / 60) * 60

		bk := bucketKey{bucketTS: bTS, client: client, host: resolvedHost, port: port, action: action}
		if rec, exists := buckets[bk]; exists {
			rec.Hits++
			if tsSec > rec.LastTS {
				rec.LastTS = tsSec
				rec.ClientIP = clientIP
			}
			if rec.SampleURL == "" && sampleURL != "" {
				rec.SampleURL = sampleURL
			}
		} else {
			buckets[bk] = &VisitRecord{
				BucketTS:   bTS,
				Client:     client,
				Host:       resolvedHost,
				RootDomain: rootDom,
				DestPort:   port,
				Action:     action,
				Protocol:   proto,
				InboundTag: inboundTag,
				ClientIP:   clientIP,
				DestIP:     destIP,
				SampleURL:  sampleURL,
				IsNoise:    noise,
				Hits:       1,
				FirstTS:    tsSec,
				LastTS:     tsSec,
			}
		}

		t.liveFeed = append(t.liveFeed, LiveEvent{
			Timestamp:  tsSec,
			Client:     client,
			Host:       resolvedHost,
			RootDomain: rootDom,
			Port:       port,
			Protocol:   proto,
			Action:     action,
			InboundTag: inboundTag,
			ClientIP:   clientIP,
			DestIP:     destIP,
			IsNoise:    noise,
		})
		if len(t.liveFeed) > 250 {
			t.liveFeed = t.liveFeed[len(t.liveFeed)-250:]
		}
	}
	t.mu.Unlock()

	if len(newDNS) == 0 && len(buckets) == 0 {
		return
	}

	nowSec := time.Now().Unix()
	tx, err := t.st.RawDB().Begin()
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()

	if len(newDNS) > 0 {
		stmt, err := tx.Prepare(`INSERT INTO dns_cache(ip, domain, updated_at) VALUES(?, ?, ?) ON CONFLICT(ip) DO UPDATE SET domain = excluded.domain, updated_at = excluded.updated_at`)
		if err == nil {
			for ip, dom := range newDNS {
				_, _ = stmt.Exec(ip, dom, nowSec)
			}
			stmt.Close()
		}
	}

	if len(buckets) > 0 {
		stmt, err := tx.Prepare(`
			INSERT INTO activity_visits(
				bucket_ts, client, host, root_domain, dest_port, action,
				protocol, inbound_tag, client_ip, dest_ip, sample_url,
				is_noise, hits, first_ts, last_ts
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(bucket_ts, client, host, dest_port, action) DO UPDATE SET
				hits = activity_visits.hits + excluded.hits,
				last_ts = MAX(activity_visits.last_ts, excluded.last_ts),
				client_ip = excluded.client_ip`)
		if err == nil {
			for _, rec := range buckets {
				noiseInt := 0
				if rec.IsNoise {
					noiseInt = 1
				}
				_, _ = stmt.Exec(
					rec.BucketTS, rec.Client, rec.Host, rec.RootDomain, rec.DestPort, rec.Action,
					rec.Protocol, rec.InboundTag, rec.ClientIP, rec.DestIP, rec.SampleURL,
					noiseInt, rec.Hits, rec.FirstTS, rec.LastTS,
				)
			}
			stmt.Close()
		}
	}
	_ = tx.Commit()
}

func (t *Tracker) rememberIPLocked(ip, dom string) {
	if len(t.ipCache) > 20000 {
		// Simple trim
		for k := range t.ipCache {
			delete(t.ipCache, k)
			if len(t.ipCache) <= 15000 {
				break
			}
		}
	}
	t.ipCache[ip] = dom
}

func (t *Tracker) QueryOverview(hours int, client, search, action string, hideNoise bool, limit int) (OverviewResponse, error) {
	_ = t.PollOnce()
	retain := t.st.GetPanelConfig().ActivityRetainDays
	if hours <= 0 {
		hours = 24
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	since := time.Now().Unix() - int64(hours)*3600

	where := []string{"last_ts >= ?"}
	args := []any{since}
	if hideNoise {
		where = append(where, "is_noise = 0")
	}
	if client != "" {
		where = append(where, "client = ?")
		args = append(args, client)
	}
	if action == "accepted" || action == "blocked" {
		where = append(where, "action = ?")
		args = append(args, action)
	}
	if search != "" {
		needle := "%" + strings.ToLower(strings.TrimSpace(search)) + "%"
		where = append(where, "(LOWER(host) LIKE ? OR LOWER(root_domain) LIKE ? OR LOWER(client) LIKE ? OR client_ip LIKE ?)")
		args = append(args, needle, needle, needle, needle)
	}
	whereSQL := strings.Join(where, " AND ")

	db := t.st.RawDB()
	onlineMap := t.GetOnlineIPs()

	// 1. Client summaries
	cWhere := "last_ts >= ?"
	if hideNoise {
		cWhere += " AND is_noise = 0"
	}
	cRows, err := db.Query(fmt.Sprintf(`
		SELECT client, COUNT(DISTINCT root_domain), COALESCE(SUM(hits),0),
		       COALESCE(SUM(CASE WHEN action='blocked' THEN hits ELSE 0 END),0),
		       MAX(last_ts), MAX(client_ip)
		FROM activity_visits
		WHERE %s
		GROUP BY client ORDER BY MAX(last_ts) DESC`, cWhere), since)
	var clients []ClientSummary
	if err == nil {
		for cRows.Next() {
			var cs ClientSummary
			if cRows.Scan(&cs.Client, &cs.UniqueSites, &cs.TotalHits, &cs.BlockedHits, &cs.LastSeen, &cs.LastIP) == nil {
				cs.OnlineIPs = onlineMap[cs.Client]
				if cs.OnlineIPs == nil {
					cs.OnlineIPs = []string{}
				}
				clients = append(clients, cs)
			}
		}
		cRows.Close()
	}
	if clients == nil {
		clients = []ClientSummary{}
	}

	// 2. Top domains
	dRows, err := db.Query(fmt.Sprintf(`
		SELECT root_domain, COALESCE(SUM(hits),0) AS th, COUNT(DISTINCT client),
		       COALESCE(SUM(CASE WHEN action='blocked' THEN hits ELSE 0 END),0), MAX(last_ts)
		FROM activity_visits
		WHERE %s
		GROUP BY root_domain ORDER BY th DESC LIMIT 25`, whereSQL), args...)
	var domains []DomainRank
	if err == nil {
		for dRows.Next() {
			var dr DomainRank
			if dRows.Scan(&dr.RootDomain, &dr.TotalHits, &dr.UniqueClients, &dr.BlockedHits, &dr.LastSeen) == nil {
				domains = append(domains, dr)
			}
		}
		dRows.Close()
	}
	if domains == nil {
		domains = []DomainRank{}
	}

	// 3. Detailed history
	hArgs := append(append([]any{}, args...), limit)
	hRows, err := db.Query(fmt.Sprintf(`
		SELECT bucket_ts, client, host, root_domain, dest_port, action,
		       protocol, inbound_tag, client_ip, dest_ip, sample_url,
		       is_noise, hits, first_ts, last_ts
		FROM activity_visits
		WHERE %s
		ORDER BY last_ts DESC LIMIT ?`, whereSQL), hArgs...)
	var history []VisitRecord
	if err == nil {
		for hRows.Next() {
			var vr VisitRecord
			var noiseInt int
			if hRows.Scan(
				&vr.BucketTS, &vr.Client, &vr.Host, &vr.RootDomain, &vr.DestPort, &vr.Action,
				&vr.Protocol, &vr.InboundTag, &vr.ClientIP, &vr.DestIP, &vr.SampleURL,
				&noiseInt, &vr.Hits, &vr.FirstTS, &vr.LastTS,
			) == nil {
				vr.IsNoise = noiseInt != 0
				history = append(history, vr)
			}
		}
		hRows.Close()
	}
	if history == nil {
		history = []VisitRecord{}
	}

	var storedBuckets, storedHits int64
	_ = db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(hits),0) FROM activity_visits`).Scan(&storedBuckets, &storedHits)

	var logSize int64
	if st, err := os.Stat(t.logPath); err == nil {
		logSize = st.Size()
	}

	return OverviewResponse{
		AccessLogBytes: logSize,
		StoredBuckets:  storedBuckets,
		StoredHits:     storedHits,
		RetentionDays:  retain,
		Clients:        clients,
		TopDomains:     domains,
		History:        history,
		LiveFeed:       t.GetLiveFeed(client, hideNoise, 80),
	}, nil
}

func (t *Tracker) GetLiveFeed(client string, hideNoise bool, limit int) []LiveEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []LiveEvent
	for i := len(t.liveFeed) - 1; i >= 0; i-- {
		ev := t.liveFeed[i]
		if client != "" && ev.Client != client {
			continue
		}
		if hideNoise && ev.IsNoise {
			continue
		}
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	if out == nil {
		out = []LiveEvent{}
	}
	return out
}

func (t *Tracker) ExportCSV(hours int, client, search string, hideNoise bool) ([]byte, error) {
	_ = t.PollOnce()
	if hours <= 0 {
		hours = 720
	}
	since := time.Now().Unix() - int64(hours)*3600
	where := []string{"last_ts >= ?"}
	args := []any{since}
	if hideNoise {
		where = append(where, "is_noise = 0")
	}
	if client != "" {
		where = append(where, "client = ?")
		args = append(args, client)
	}
	if search != "" {
		needle := "%" + strings.ToLower(strings.TrimSpace(search)) + "%"
		where = append(where, "(LOWER(host) LIKE ? OR LOWER(root_domain) LIKE ? OR LOWER(client) LIKE ?)")
		args = append(args, needle, needle, needle)
	}

	rows, err := t.st.RawDB().Query(fmt.Sprintf(`
		SELECT last_ts, client, root_domain, host, dest_port, protocol, action, hits, client_ip, dest_ip, inbound_tag, sample_url
		FROM activity_visits
		WHERE %s ORDER BY last_ts DESC LIMIT 50000`, strings.Join(where, " AND ")), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"timestamp_utc", "client", "website_root", "full_host", "port", "protocol", "status", "connections", "client_ip", "dest_ip", "inbound", "plain_http_url"})
	for rows.Next() {
		var ts int64
		var cl, root, host, proto, act, cip, dip, ib, surl string
		var port, hits int
		if rows.Scan(&ts, &cl, &root, &host, &port, &proto, &act, &hits, &cip, &dip, &ib, &surl) == nil {
			_ = w.Write([]string{
				time.Unix(ts, 0).UTC().Format("2006-01-02 15:04:05"),
				cl, root, host, strconv.Itoa(port), proto, act, strconv.Itoa(hits), cip, dip, ib, surl,
			})
		}
	}
	w.Flush()
	return buf.Bytes(), nil
}

func ExtractRootDomain(host string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || isIP(h) {
		return h
	}
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if compoundSLDs[lastTwo] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + lastTwo
	}
	return lastTwo
}

func parseLogTimestamp(dtStr, usStr string) (float64, bool) {
	tm, err := time.Parse("2006/01/02 15:04:05", dtStr)
	if err != nil {
		return 0, false
	}
	if len(usStr) > 6 {
		usStr = usStr[:6]
	}
	for len(usStr) < 6 {
		usStr += "0"
	}
	us, _ := strconv.ParseFloat(usStr, 64)
	return float64(tm.UTC().Unix()) + (us / 1_000_000.0), true
}

func parseSourceIP(src string) string {
	if strings.HasPrefix(src, "[") {
		if idx := strings.Index(src, "]"); idx != -1 {
			return src[1:idx]
		}
	}
	if host, _, err := net.SplitHostPort(src); err == nil {
		return host
	}
	return src
}

func parseTargetToken(target string) (proto, host string, port int, sampleURL string) {
	t := strings.TrimSpace(target)
	proto = "tcp"
	if strings.HasPrefix(t, "tcp:") || strings.HasPrefix(t, "udp:") {
		proto = strings.ToLower(t[:3])
		t = t[4:]
	}
	if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
		sampleURL = t
		if u, err := url.Parse(t); err == nil {
			host = strings.ToLower(u.Hostname())
			p, _ := strconv.Atoi(u.Port())
			if p == 0 {
				if u.Scheme == "https" {
					p = 443
				} else {
					p = 80
				}
			}
			return proto, host, p, sampleURL
		}
	}
	if h, pStr, err := net.SplitHostPort(t); err == nil {
		p, _ := strconv.Atoi(pStr)
		return proto, strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), "."), p, ""
	}
	return proto, strings.TrimSuffix(strings.ToLower(t), "."), 0, ""
}

func parseRouteTags(route string) (string, string) {
	if strings.Contains(route, "->") {
		parts := strings.SplitN(route, "->", 2)
		return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	}
	return strings.TrimSpace(route), ""
}

func isIP(val string) bool {
	return net.ParseIP(strings.Trim(val, "[]")) != nil
}

func isNoiseTraffic(host, destIP string, port int) bool {
	if port == 53 || port == 853 || port == 123 || port == 5228 {
		return true
	}
	if noiseHosts[host] || noiseHosts[destIP] {
		return true
	}
	return strings.HasSuffix(host, ".in-addr.arpa") || strings.HasSuffix(host, ".ip6.arpa")
}

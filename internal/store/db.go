package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/SPW-SL/SPW-XUI/internal/crypto"
	_ "modernc.org/sqlite"
)

type Store struct {
	db     *sql.DB
	dbPath string
	mu     sync.Mutex
}

func Open(dbPath string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db, dbPath: dbPath}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) DBPath() string {
	return s.dbPath
}

func (s *Store) RawDB() *sql.DB {
	return s.db
}

func (s *Store) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS sessions (
		token_hash TEXT PRIMARY KEY,
		username TEXT NOT NULL,
		ip TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);

	CREATE TABLE IF NOT EXISTS inbounds (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		remark TEXT NOT NULL DEFAULT '',
		enable INTEGER NOT NULL DEFAULT 1,
		listen TEXT NOT NULL DEFAULT '',
		port INTEGER NOT NULL UNIQUE,
		protocol TEXT NOT NULL,
		tag TEXT NOT NULL UNIQUE,
		up_bytes INTEGER NOT NULL DEFAULT 0,
		down_bytes INTEGER NOT NULL DEFAULT 0,
		total_bytes INTEGER NOT NULL DEFAULT 0,
		expiry_time INTEGER NOT NULL DEFAULT 0,
		protocol_settings TEXT NOT NULL DEFAULT '{}',
		stream_settings TEXT NOT NULL DEFAULT '{}',
		sniffing_settings TEXT NOT NULL DEFAULT '{}',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);

	CREATE TABLE IF NOT EXISTS clients (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
		email TEXT NOT NULL UNIQUE,
		uuid TEXT NOT NULL DEFAULT '',
		password TEXT NOT NULL DEFAULT '',
		flow TEXT NOT NULL DEFAULT '',
		enable INTEGER NOT NULL DEFAULT 1,
		limit_ip INTEGER NOT NULL DEFAULT 0,
		total_bytes INTEGER NOT NULL DEFAULT 0,
		up_bytes INTEGER NOT NULL DEFAULT 0,
		down_bytes INTEGER NOT NULL DEFAULT 0,
		expiry_time INTEGER NOT NULL DEFAULT 0,
		reset_days INTEGER NOT NULL DEFAULT 0,
		last_reset_at INTEGER NOT NULL DEFAULT 0,
		sub_id TEXT NOT NULL DEFAULT '',
		tg_id TEXT NOT NULL DEFAULT '',
		comment TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_clients_inbound ON clients(inbound_id);
	CREATE INDEX IF NOT EXISTS idx_clients_sub_id ON clients(sub_id);

	CREATE TABLE IF NOT EXISTS activity_visits (
		bucket_ts INTEGER NOT NULL,
		client TEXT NOT NULL,
		host TEXT NOT NULL,
		root_domain TEXT NOT NULL,
		dest_port INTEGER NOT NULL,
		action TEXT NOT NULL,
		protocol TEXT NOT NULL DEFAULT 'tcp',
		inbound_tag TEXT NOT NULL DEFAULT '',
		client_ip TEXT NOT NULL DEFAULT '',
		dest_ip TEXT NOT NULL DEFAULT '',
		sample_url TEXT NOT NULL DEFAULT '',
		is_noise INTEGER NOT NULL DEFAULT 0,
		hits INTEGER NOT NULL DEFAULT 1,
		first_ts INTEGER NOT NULL,
		last_ts INTEGER NOT NULL,
		PRIMARY KEY (bucket_ts, client, host, dest_port, action)
	);
	CREATE INDEX IF NOT EXISTS idx_activity_last_ts ON activity_visits(last_ts DESC);
	CREATE INDEX IF NOT EXISTS idx_activity_client_ts ON activity_visits(client, last_ts DESC);
	CREATE INDEX IF NOT EXISTS idx_activity_root_ts ON activity_visits(root_domain, last_ts DESC);

	CREATE TABLE IF NOT EXISTS dns_cache (
		ip TEXT PRIMARY KEY,
		domain TEXT NOT NULL,
		updated_at INTEGER NOT NULL
	);
	`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}

	// Ensure default admin account exists
	if s.GetSetting("admin_username", "") == "" {
		_ = s.SetSetting("admin_username", "admin")
	}
	if s.GetSetting("admin_password_hash", "") == "" {
		hash, err := crypto.HashPassword("admin")
		if err != nil {
			return err
		}
		_ = s.SetSetting("admin_password_hash", hash)
	}
	if s.GetSetting("panel_config", "") == "" {
		_ = s.SavePanelConfig(DefaultPanelConfig())
	}
	if s.GetSetting("routing_config", "") == "" {
		_ = s.SaveRoutingConfig(DefaultRoutingConfig())
	}
	return nil
}

// -----------------------
// SETTINGS & AUTH
// -----------------------

func (s *Store) GetSetting(key, fallback string) string {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if err != nil {
		return fallback
	}
	return val
}

func (s *Store) SetSetting(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) GetPanelConfig() PanelConfig {
	cfg := DefaultPanelConfig()
	raw := s.GetSetting("panel_config", "")
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.ListenPort <= 0 {
		cfg.ListenPort = 2053
	}
	if cfg.BasePath == "" {
		cfg.BasePath = "/"
	}
	if !strings.HasPrefix(cfg.BasePath, "/") {
		cfg.BasePath = "/" + cfg.BasePath
	}
	if cfg.SubPath == "" {
		cfg.SubPath = "/sub/"
	}
	if cfg.ActivityRetainDays <= 0 {
		cfg.ActivityRetainDays = 30
	}
	return cfg
}

func (s *Store) SavePanelConfig(cfg PanelConfig) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.SetSetting("panel_config", string(b))
}

func (s *Store) GetRoutingConfig() RoutingConfig {
	cfg := DefaultRoutingConfig()
	raw := s.GetSetting("routing_config", "")
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	return cfg
}

func (s *Store) SaveRoutingConfig(cfg RoutingConfig) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.SetSetting("routing_config", string(b))
}

func (s *Store) GetTelegramConfig() TelegramConfig {
	var cfg TelegramConfig
	raw := s.GetSetting("telegram_config", "")
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	return cfg
}

func (s *Store) SaveTelegramConfig(cfg TelegramConfig) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.SetSetting("telegram_config", string(b))
}

func (s *Store) UpdateAdminCredentials(username, newPassword string) error {
	hash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if strings.TrimSpace(username) != "" {
		if err := s.SetSetting("admin_username", strings.TrimSpace(username)); err != nil {
			return err
		}
	}
	if err := s.SetSetting("admin_password_hash", hash); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(`DELETE FROM sessions`)
	return nil
}

func (s *Store) CreateSession(username, ip string, ttlHours int) (string, error) {
	tok, err := crypto.RandomToken(32)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(tok))
	h := hex.EncodeToString(sum[:])
	now := time.Now().Unix()
	if ttlHours <= 0 {
		ttlHours = 168
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, now)
	_, err = s.db.Exec(`INSERT INTO sessions(token_hash, username, ip, created_at, expires_at) VALUES(?, ?, ?, ?, ?)`,
		h, username, ip, now, now+int64(ttlHours*3600))
	return tok, err
}

func (s *Store) ValidateSession(rawToken string) (string, bool) {
	if rawToken == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(rawToken))
	h := hex.EncodeToString(sum[:])
	var username string
	var exp int64
	err := s.db.QueryRow(`SELECT username, expires_at FROM sessions WHERE token_hash = ?`, h).Scan(&username, &exp)
	if err != nil || exp < time.Now().Unix() {
		return "", false
	}
	return username, true
}

func (s *Store) DeleteSession(rawToken string) {
	if rawToken == "" {
		return
	}
	sum := sha256.Sum256([]byte(rawToken))
	h := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, h)
}

// -----------------------
// INBOUNDS & CLIENTS CRUD
// -----------------------

func (s *Store) ListInbounds() ([]Inbound, error) {
	rows, err := s.db.Query(`
		SELECT id, remark, enable, listen, port, protocol, tag,
		       up_bytes, down_bytes, total_bytes, expiry_time,
		       protocol_settings, stream_settings, sniffing_settings,
		       created_at, updated_at
		FROM inbounds ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Inbound
	for rows.Next() {
		ib, err := scanInbound(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, ib)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	clientsByInbound, err := s.listClientsGrouped()
	if err != nil {
		return nil, err
	}
	for i := range list {
		list[i].Clients = clientsByInbound[list[i].ID]
		if list[i].Clients == nil {
			list[i].Clients = []Client{}
		}
	}
	return list, nil
}

func (s *Store) GetInbound(id int64) (Inbound, error) {
	row := s.db.QueryRow(`
		SELECT id, remark, enable, listen, port, protocol, tag,
		       up_bytes, down_bytes, total_bytes, expiry_time,
		       protocol_settings, stream_settings, sniffing_settings,
		       created_at, updated_at
		FROM inbounds WHERE id = ?`, id)
	ib, err := scanInbound(row)
	if err != nil {
		return Inbound{}, err
	}
	clients, err := s.ListClientsByInbound(ib.ID)
	if err != nil {
		return Inbound{}, err
	}
	ib.Clients = clients
	return ib, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanInbound(rs rowScanner) (Inbound, error) {
	var ib Inbound
	var enableInt int
	var protoJSON, streamJSON, sniffJSON string
	err := rs.Scan(
		&ib.ID, &ib.Remark, &enableInt, &ib.Listen, &ib.Port, &ib.Protocol, &ib.Tag,
		&ib.UpBytes, &ib.DownBytes, &ib.TotalBytes, &ib.ExpiryTime,
		&protoJSON, &streamJSON, &sniffJSON,
		&ib.CreatedAt, &ib.UpdatedAt,
	)
	if err != nil {
		return Inbound{}, err
	}
	ib.Enable = enableInt != 0
	_ = json.Unmarshal([]byte(protoJSON), &ib.ProtocolSettings)
	_ = json.Unmarshal([]byte(streamJSON), &ib.Stream)
	_ = json.Unmarshal([]byte(sniffJSON), &ib.Sniffing)
	if ib.Stream.Network == "" {
		ib.Stream.Network = "tcp"
	}
	if ib.Stream.Security == "" {
		ib.Stream.Security = "none"
	}
	if len(ib.Sniffing.DestOverride) == 0 {
		ib.Sniffing.DestOverride = []string{"http", "tls", "quic", "fakedns"}
	}
	return ib, nil
}

func (s *Store) CreateInbound(ib *Inbound) error {
	if ib.Port < 1 || ib.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if ib.Tag == "" {
		ib.Tag = fmt.Sprintf("inbound-%d", ib.Port)
	}
	if ib.Stream.Network == "" {
		ib.Stream.Network = "tcp"
	}
	if ib.Stream.Security == "" {
		ib.Stream.Security = "none"
	}
	if len(ib.Sniffing.DestOverride) == 0 {
		ib.Sniffing.DestOverride = []string{"http", "tls", "quic", "fakedns"}
	}
	protoJSON, _ := json.Marshal(ib.ProtocolSettings)
	streamJSON, _ := json.Marshal(ib.Stream)
	sniffJSON, _ := json.Marshal(ib.Sniffing)
	now := time.Now().Unix()

	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`
		INSERT INTO inbounds(
			remark, enable, listen, port, protocol, tag,
			up_bytes, down_bytes, total_bytes, expiry_time,
			protocol_settings, stream_settings, sniffing_settings,
			created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ib.Remark, boolToInt(ib.Enable), ib.Listen, ib.Port, ib.Protocol, ib.Tag,
		ib.UpBytes, ib.DownBytes, ib.TotalBytes, ib.ExpiryTime,
		string(protoJSON), string(streamJSON), string(sniffJSON),
		now, now,
	)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	ib.ID = id
	ib.CreatedAt = now
	ib.UpdatedAt = now

	for i := range ib.Clients {
		ib.Clients[i].InboundID = id
		if err := s.insertClientLocked(&ib.Clients[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpdateInbound(ib *Inbound) error {
	if ib.Port < 1 || ib.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	ib.Tag = fmt.Sprintf("inbound-%d", ib.Port)
	protoJSON, _ := json.Marshal(ib.ProtocolSettings)
	streamJSON, _ := json.Marshal(ib.Stream)
	sniffJSON, _ := json.Marshal(ib.Sniffing)
	now := time.Now().Unix()

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		UPDATE inbounds SET
			remark = ?, enable = ?, listen = ?, port = ?, protocol = ?, tag = ?,
			total_bytes = ?, expiry_time = ?,
			protocol_settings = ?, stream_settings = ?, sniffing_settings = ?,
			updated_at = ?
		WHERE id = ?`,
		ib.Remark, boolToInt(ib.Enable), ib.Listen, ib.Port, ib.Protocol, ib.Tag,
		ib.TotalBytes, ib.ExpiryTime,
		string(protoJSON), string(streamJSON), string(sniffJSON),
		now, ib.ID,
	)
	return err
}

func (s *Store) DeleteInbound(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM inbounds WHERE id = ?`, id)
	return err
}

func (s *Store) listClientsGrouped() (map[int64][]Client, error) {
	rows, err := s.db.Query(`
		SELECT id, inbound_id, email, uuid, password, flow, enable, limit_ip,
		       total_bytes, up_bytes, down_bytes, expiry_time, reset_days, last_reset_at,
		       sub_id, tg_id, comment, created_at, updated_at
		FROM clients ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64][]Client)
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out[c.InboundID] = append(out[c.InboundID], c)
	}
	return out, rows.Err()
}

func (s *Store) ListClientsByInbound(inboundID int64) ([]Client, error) {
	rows, err := s.db.Query(`
		SELECT id, inbound_id, email, uuid, password, flow, enable, limit_ip,
		       total_bytes, up_bytes, down_bytes, expiry_time, reset_days, last_reset_at,
		       sub_id, tg_id, comment, created_at, updated_at
		FROM clients WHERE inbound_id = ? ORDER BY id ASC`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, c)
	}
	if list == nil {
		list = []Client{}
	}
	return list, rows.Err()
}

func (s *Store) ListClientsBySubID(subID string) ([] struct {
	Client  Client
	Inbound Inbound
}, error) {
	inbounds, err := s.ListInbounds()
	if err != nil {
		return nil, err
	}
	var matches []struct {
		Client  Client
		Inbound Inbound
	}
	for _, ib := range inbounds {
		if !ib.Enable {
			continue
		}
		for _, c := range ib.Clients {
			if c.Enable && c.SubID != "" && c.SubID == subID {
				matches = append(matches, struct {
					Client  Client
					Inbound Inbound
				}{Client: c, Inbound: ib})
			}
		}
	}
	return matches, nil
}

func scanClient(rs rowScanner) (Client, error) {
	var c Client
	var en int
	err := rs.Scan(
		&c.ID, &c.InboundID, &c.Email, &c.UUID, &c.Password, &c.Flow, &en, &c.LimitIP,
		&c.TotalBytes, &c.UpBytes, &c.DownBytes, &c.ExpiryTime, &c.ResetDays, &c.LastResetAt,
		&c.SubID, &c.TgID, &c.Comment, &c.CreatedAt, &c.UpdatedAt,
	)
	c.Enable = en != 0
	return c, err
}

func (s *Store) AddClient(c *Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.insertClientLocked(c)
}

func (s *Store) insertClientLocked(c *Client) error {
	c.Email = strings.TrimSpace(c.Email)
	if c.Email == "" {
		return errors.New("client email/identifier cannot be empty")
	}
	if c.UUID == "" {
		c.UUID, _ = crypto.NewUUID()
	}
	if c.Password == "" {
		c.Password, _ = crypto.RandomToken(16)
	}
	if c.SubID == "" {
		c.SubID, _ = crypto.RandomToken(12)
	}
	now := time.Now().Unix()
	res, err := s.db.Exec(`
		INSERT INTO clients(
			inbound_id, email, uuid, password, flow, enable, limit_ip,
			total_bytes, up_bytes, down_bytes, expiry_time, reset_days, last_reset_at,
			sub_id, tg_id, comment, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.InboundID, c.Email, c.UUID, c.Password, c.Flow, boolToInt(c.Enable), c.LimitIP,
		c.TotalBytes, c.UpBytes, c.DownBytes, c.ExpiryTime, c.ResetDays, now,
		c.SubID, c.TgID, c.Comment, now, now,
	)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	c.ID = id
	c.CreatedAt = now
	c.UpdatedAt = now
	return nil
}

func (s *Store) UpdateClient(c *Client) error {
	c.Email = strings.TrimSpace(c.Email)
	if c.Email == "" {
		return errors.New("client email/identifier cannot be empty")
	}
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		UPDATE clients SET
			email = ?, uuid = ?, password = ?, flow = ?, enable = ?, limit_ip = ?,
			total_bytes = ?, expiry_time = ?, reset_days = ?,
			sub_id = ?, tg_id = ?, comment = ?, updated_at = ?
		WHERE id = ?`,
		c.Email, c.UUID, c.Password, c.Flow, boolToInt(c.Enable), c.LimitIP,
		c.TotalBytes, c.ExpiryTime, c.ResetDays,
		c.SubID, c.TgID, c.Comment, now, c.ID,
	)
	return err
}

func (s *Store) DeleteClient(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM clients WHERE id = ?`, id)
	return err
}

func (s *Store) ResetClientTraffic(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE clients SET up_bytes = 0, down_bytes = 0, last_reset_at = ? WHERE id = ?`, time.Now().Unix(), id)
	return err
}

func (s *Store) ResetInboundTraffic(inboundID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	_, _ = s.db.Exec(`UPDATE inbounds SET up_bytes = 0, down_bytes = 0 WHERE id = ?`, inboundID)
	_, err := s.db.Exec(`UPDATE clients SET up_bytes = 0, down_bytes = 0, last_reset_at = ? WHERE inbound_id = ?`, now, inboundID)
	return err
}

// TrafficDelta holds incremental byte counters collected from Xray's gRPC StatsService.
type TrafficDelta struct {
	InboundUp   map[string]int64 // tag -> uplink delta
	InboundDown map[string]int64 // tag -> downlink delta
	ClientUp    map[string]int64 // email -> uplink delta
	ClientDown  map[string]int64 // email -> downlink delta
}

// ApplyTrafficAndEnforceQuotas applies Xray byte deltas, activates Start-on-First-Use negative expiry timers,
// runs periodic traffic resets, and disables clients/inbounds that exceed quota or expiry.
// Returns (needsXrayReload bool, newlyDepletedEmails []string).
func (s *Store) ApplyTrafficAndEnforceQuotas(delta TrafficDelta) (bool, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return false, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	for tag, up := range delta.InboundUp {
		if up > 0 {
			_, _ = tx.Exec(`UPDATE inbounds SET up_bytes = up_bytes + ? WHERE tag = ?`, up, tag)
		}
	}
	for tag, down := range delta.InboundDown {
		if down > 0 {
			_, _ = tx.Exec(`UPDATE inbounds SET down_bytes = down_bytes + ? WHERE tag = ?`, down, tag)
		}
	}
	for email, up := range delta.ClientUp {
		if up > 0 {
			_, _ = tx.Exec(`UPDATE clients SET up_bytes = up_bytes + ? WHERE email = ?`, up, email)
		}
	}
	for email, down := range delta.ClientDown {
		if down > 0 {
			_, _ = tx.Exec(`UPDATE clients SET down_bytes = down_bytes + ? WHERE email = ?`, down, email)
		}
	}

	nowSec := time.Now().Unix()
	nowMs := time.Now().UnixMilli()
	needsReload := false
	var depleted []string

	// 1. Activate Start-on-First-Use negative expiry timers when client has traffic > 0
	_, _ = tx.Exec(`
		UPDATE clients
		SET expiry_time = ? + ABS(expiry_time)
		WHERE expiry_time < 0 AND (up_bytes + down_bytes) > 0`, nowMs)

	// 2. Periodic traffic resets (reset_days > 0)
	_, _ = tx.Exec(`
		UPDATE clients
		SET up_bytes = 0, down_bytes = 0, last_reset_at = ?
		WHERE reset_days > 0 AND (? - last_reset_at) >= (reset_days * 86400)`, nowSec, nowSec)

	// 3. Find enabled clients that exceeded quota or expired
	rows, err := tx.Query(`
		SELECT id, email FROM clients
		WHERE enable = 1 AND (
			(total_bytes > 0 AND (up_bytes + down_bytes) >= total_bytes) OR
			(expiry_time > 0 AND expiry_time <= ?)
		)`, nowMs)
	if err == nil {
		var disableIDs []int64
		for rows.Next() {
			var cid int64
			var em string
			if err := rows.Scan(&cid, &em); err == nil {
				disableIDs = append(disableIDs, cid)
				depleted = append(depleted, em)
			}
		}
		rows.Close()
		for _, cid := range disableIDs {
			_, _ = tx.Exec(`UPDATE clients SET enable = 0, updated_at = ? WHERE id = ?`, nowSec, cid)
			needsReload = true
		}
	}

	// 4. Check inbound quotas / expiry
	ibRes, err := tx.Exec(`
		UPDATE inbounds SET enable = 0, updated_at = ?
		WHERE enable = 1 AND (
			(total_bytes > 0 AND (up_bytes + down_bytes) >= total_bytes) OR
			(expiry_time > 0 AND expiry_time <= ?)
		)`, nowSec, nowMs)
	if err == nil {
		if affected, _ := ibRes.RowsAffected(); affected > 0 {
			needsReload = true
		}
	}

	if err := tx.Commit(); err != nil {
		return false, nil, err
	}
	return needsReload, depleted, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

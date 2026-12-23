package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SPW-SL/SPW-XUI/internal/activity"
	"github.com/SPW-SL/SPW-XUI/internal/config"
	"github.com/SPW-SL/SPW-XUI/internal/crypto"
	"github.com/SPW-SL/SPW-XUI/internal/ops"
	"github.com/SPW-SL/SPW-XUI/internal/store"
	"github.com/SPW-SL/SPW-XUI/internal/sub"
	"github.com/SPW-SL/SPW-XUI/internal/xray"
	"rsc.io/qr"
)

type Server struct {
	paths     config.Paths
	st        *store.Store
	xrayMgr   *xray.Manager
	tracker   *activity.Tracker
	tg        *ops.TelegramService
	rateMu    sync.Mutex
	loginFail map[string][]int64
	stopCh    chan struct{}
}

func NewServer(paths config.Paths, st *store.Store, xrayMgr *xray.Manager, tracker *activity.Tracker) *Server {
	return &Server{
		paths:     paths,
		st:        st,
		xrayMgr:   xrayMgr,
		tracker:   tracker,
		tg:        ops.NewTelegramService(st),
		loginFail: make(map[string][]int64),
		stopCh:    make(chan struct{}),
	}
}

// StartBackgroundJobs runs 10-second Xray gRPC traffic collection, quota/expiry enforcement, and scheduled Telegram DB backups.
func (s *Server) StartBackgroundJobs() {
	go func() {
		statsTicker := time.NewTicker(10 * time.Second)
		defer statsTicker.Stop()
		var lastBackupUnix int64
		for {
			select {
			case <-statsTicker.C:
				depleted, err := s.xrayMgr.CollectStatsOnce()
				if err == nil && len(depleted) > 0 {
					s.tg.NotifyDepletedClients(depleted)
				}
				tgCfg := s.st.GetTelegramConfig()
				if tgCfg.Enabled && tgCfg.DailyBackupHours > 0 {
					now := time.Now().Unix()
					if lastBackupUnix == 0 {
						lastBackupUnix = now
					} else if now-lastBackupUnix >= int64(tgCfg.DailyBackupHours)*3600 {
						_ = s.tg.SendBackup("SPW X-UI Automated Scheduled Backup")
						lastBackupUnix = now
					}
				}
			case <-s.stopCh:
				return
			}
		}
	}()
}

func (s *Server) Stop() {
	close(s.stopCh)
}

func (s *Server) Handler() http.Handler {
	staticSub, _ := fs.Sub(StaticFS, "static")
	staticServer := http.FileServer(http.FS(staticSub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panelCfg := s.st.GetPanelConfig()
		subPrefix := normalizeSlashPrefix(panelCfg.SubPath, "/sub/")

		// 1. Public Subscription endpoint (always accessible regardless of panel secret BasePath)
		if strings.HasPrefix(r.URL.Path, subPrefix) {
			subID := strings.Trim(strings.TrimPrefix(r.URL.Path, subPrefix), "/")
			s.handlePublicSubscription(w, r, subID)
			return
		}

		// 2. Enforce dynamic Panel BasePath (e.g. "/" or "/secretpanel/")
		base := normalizeBasePath(panelCfg.BasePath)
		if base != "/" {
			noTrail := strings.TrimSuffix(base, "/")
			if r.URL.Path == noTrail {
				http.Redirect(w, r, base, http.StatusMovedPermanently)
				return
			}
			if !strings.HasPrefix(r.URL.Path, base) {
				http.NotFound(w, r)
				return
			}
		}

		relPath := "/" + strings.TrimPrefix(r.URL.Path, base)

		// 3. Static assets & SPA index
		if relPath == "/" || relPath == "/index.html" {
			s.serveIndexHTML(w, base)
			return
		}
		if strings.HasPrefix(relPath, "/static/") {
			r2 := r.Clone(r.Context())
			r2.URL.Path = strings.TrimPrefix(relPath, "/static")
			staticServer.ServeHTTP(w, r2)
			return
		}

		// 4. API Router
		if strings.HasPrefix(relPath, "/api/") {
			s.routeAPI(w, r, strings.TrimPrefix(relPath, "/api"))
			return
		}

		http.NotFound(w, r)
	})
}

func (s *Server) serveIndexHTML(w http.ResponseWriter, basePath string) {
	raw, err := StaticFS.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "UI asset missing", http.StatusInternalServerError)
		return
	}
	injected := strings.Replace(string(raw), "<!--BASE_HREF-->", fmt.Sprintf(`<base href="%s">`, basePath), 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	_, _ = w.Write([]byte(injected))
}

func (s *Server) routeAPI(w http.ResponseWriter, r *http.Request, apiPath string) {
	// Public auth endpoints
	switch {
	case apiPath == "/auth/status" && r.Method == http.MethodGet:
		s.handleAuthStatus(w, r)
		return
	case apiPath == "/auth/login" && r.Method == http.MethodPost:
		s.handleAuthLogin(w, r)
		return
	case apiPath == "/auth/logout" && r.Method == http.MethodPost:
		s.handleAuthLogout(w, r)
		return
	}

	// All remaining API routes require valid admin session
	username, ok := s.checkSession(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	switch {
	case apiPath == "/auth/password" && r.Method == http.MethodPost:
		s.handleChangePassword(w, r, username)
	case apiPath == "/auth/totp/setup" && r.Method == http.MethodPost:
		s.handleTOTPSetup(w, username)
	case apiPath == "/auth/totp/enable" && r.Method == http.MethodPost:
		s.handleTOTPEnable(w, r)
	case apiPath == "/auth/totp/disable" && r.Method == http.MethodPost:
		s.handleTOTPDisable(w, r)

	case apiPath == "/qr" && r.Method == http.MethodGet:
		s.handleQRSVG(w, r)

	case apiPath == "/dashboard" && r.Method == http.MethodGet:
		s.handleDashboard(w)

	case apiPath == "/xray/start" && r.Method == http.MethodPost:
		if err := s.xrayMgr.Start(); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.xrayMgr.Status()})
	case apiPath == "/xray/stop" && r.Method == http.MethodPost:
		_ = s.xrayMgr.Stop()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.xrayMgr.Status()})
	case apiPath == "/xray/restart" && r.Method == http.MethodPost:
		if err := s.xrayMgr.Restart(); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.xrayMgr.Status()})
	case apiPath == "/xray/config" && r.Method == http.MethodGet:
		s.handlePreviewXrayConfig(w)
	case apiPath == "/xray/logs" && r.Method == http.MethodGet:
		s.handleXrayLogs(w, r)
	case apiPath == "/xray/releases" && r.Method == http.MethodGet:
		tags, err := s.xrayMgr.ListGitHubReleases()
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"versions": tags})
	case apiPath == "/xray/install" && r.Method == http.MethodPost:
		var req struct {
			Version string `json:"version"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := s.xrayMgr.InstallVersion(req.Version); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.xrayMgr.Status()})

	// Crypto helper tools
	case apiPath == "/tools/reality-keys" && r.Method == http.MethodPost:
		kp, err := crypto.GenerateRealityKeyPair()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		sid, _ := crypto.RandomHex(4)
		writeJSON(w, http.StatusOK, map[string]any{
			"privateKey": kp.PrivateKey,
			"publicKey":  kp.PublicKey,
			"shortId":    sid,
		})
	case apiPath == "/tools/wireguard-keys" && r.Method == http.MethodPost:
		kp, err := crypto.GenerateWireGuardKeyPair()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, kp)
	case apiPath == "/tools/ss2022-key" && r.Method == http.MethodPost:
		var req struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		k, _ := crypto.GenerateSS2022Key(req.Method)
		writeJSON(w, http.StatusOK, map[string]any{"key": k})
	case apiPath == "/tools/uuid" && r.Method == http.MethodPost:
		u, _ := crypto.NewUUID()
		subID, _ := crypto.RandomToken(12)
		pw, _ := crypto.RandomToken(16)
		writeJSON(w, http.StatusOK, map[string]any{"uuid": u, "subId": subID, "password": pw})

	// Inbounds & Clients
	case apiPath == "/inbounds" && r.Method == http.MethodGet:
		s.handleListInbounds(w, r)
	case apiPath == "/inbounds" && r.Method == http.MethodPost:
		s.handleCreateInbound(w, r)
	case strings.HasPrefix(apiPath, "/inbounds/"):
		s.handleInboundSubroutes(w, r, strings.TrimPrefix(apiPath, "/inbounds/"))

	case apiPath == "/clients" && r.Method == http.MethodPost:
		s.handleAddClient(w, r)
	case strings.HasPrefix(apiPath, "/clients/"):
		s.handleClientSubroutes(w, r, strings.TrimPrefix(apiPath, "/clients/"))

	// Built-in Client Website / SNI Activity Analytics
	case apiPath == "/activity/overview" && r.Method == http.MethodGet:
		s.handleActivityOverview(w, r)
	case apiPath == "/activity/live" && r.Method == http.MethodGet:
		q := r.URL.Query()
		feed := s.tracker.GetLiveFeed(q.Get("client"), q.Get("hide_noise") != "0", 80)
		writeJSON(w, http.StatusOK, map[string]any{"items": feed})
	case apiPath == "/activity/export-csv" && r.Method == http.MethodGet:
		s.handleActivityCSV(w, r)
	case apiPath == "/activity/clear" && r.Method == http.MethodPost:
		_, _ = s.st.RawDB().Exec(`DELETE FROM activity_visits`)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	// Settings, Routing, SSL, Telegram & 3x-ui Migration
	case apiPath == "/settings/routing" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.st.GetRoutingConfig())
	case apiPath == "/settings/routing" && r.Method == http.MethodPost:
		s.handleSaveRouting(w, r)
	case apiPath == "/settings/panel" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.st.GetPanelConfig())
	case apiPath == "/settings/panel" && r.Method == http.MethodPost:
		s.handleSavePanelConfig(w, r)
	case apiPath == "/settings/telegram" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.st.GetTelegramConfig())
	case apiPath == "/settings/telegram" && r.Method == http.MethodPost:
		var cfg store.TelegramConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeErr(w, http.StatusBadRequest, "Invalid JSON")
			return
		}
		_ = s.st.SaveTelegramConfig(cfg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case apiPath == "/telegram/test" && r.Method == http.MethodPost:
		cfg := s.st.GetTelegramConfig()
		if err := ops.SendTelegramMessage(cfg.BotToken, cfg.AdminChatID, "<b>SPW X-UI</b>: Telegram bot connected successfully!"); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case apiPath == "/telegram/backup" && r.Method == http.MethodPost:
		if err := s.tg.SendBackup("SPW X-UI Manual Database Backup"); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case apiPath == "/ssl/status" && r.Method == http.MethodGet:
		pc := s.st.GetPanelConfig()
		writeJSON(w, http.StatusOK, ops.InspectCertificate(pc.CertFile, pc.KeyFile))
	case apiPath == "/ssl/self-signed" && r.Method == http.MethodPost:
		s.handleIssueSelfSigned(w, r)
	case apiPath == "/ssl/letsencrypt" && r.Method == http.MethodPost:
		s.handleIssueLetsEncrypt(w, r)

	case apiPath == "/backup/download" && r.Method == http.MethodGet:
		s.handleDownloadBackup(w)
	case apiPath == "/backup/import-3xui" && r.Method == http.MethodPost:
		s.handleImport3XUI(w, r)

	default:
		writeErr(w, http.StatusNotFound, "Unknown API endpoint")
	}
}

// -----------------------
// HANDLER IMPLEMENTATIONS
// -----------------------

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	user, ok := s.checkSession(r)
	totpEnabled := s.st.GetSetting("totp_enabled", "0") == "1"
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": ok,
		"username":      user,
		"totpEnabled":   totpEnabled,
		"appName":       config.AppName,
		"version":       config.Version,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.isRateLimited(ip) {
		writeErr(w, http.StatusTooManyRequests, "Too many failed login attempts. Try again in 5 minutes.")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totpCode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	expectedUser := s.st.GetSetting("admin_username", "admin")
	storedHash := s.st.GetSetting("admin_password_hash", "")
	if strings.TrimSpace(req.Username) != expectedUser || !crypto.VerifyPassword(req.Password, storedHash) {
		s.recordLoginFailure(ip)
		writeErr(w, http.StatusUnauthorized, "Invalid username or password")
		return
	}

	if s.st.GetSetting("totp_enabled", "0") == "1" {
		secret := s.st.GetSetting("totp_secret", "")
		if strings.TrimSpace(req.TOTPCode) == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "2FA Authenticator code required", "requireTotp": true})
			return
		}
		if !crypto.VerifyTOTP(secret, req.TOTPCode, time.Now()) {
			s.recordLoginFailure(ip)
			writeErr(w, http.StatusUnauthorized, "Invalid 2FA Authenticator code")
			return
		}
	}

	s.clearLoginFailures(ip)
	ttl := s.st.GetPanelConfig().SessionTTLHours
	tok, err := s.st.CreateSession(expectedUser, ip, ttl)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "spw_ui_session",
		Value:    tok,
		Path:     "/",
		MaxAge:   ttl * 3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	})

	if tgCfg := s.st.GetTelegramConfig(); tgCfg.Enabled && tgCfg.NotifyLogin {
		_ = s.tg.SendAdminMessage(fmt.Sprintf("<b>SPW X-UI Login</b>\nUser <code>%s</code> signed in from IP <code>%s</code>", expectedUser, ip))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": expectedUser})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("spw_ui_session"); err == nil {
		s.st.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "spw_ui_session",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, currentUser string) {
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewUsername     string `json:"newUsername"`
		NewPassword     string `json:"newPassword"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON")
		return
	}
	if !crypto.VerifyPassword(req.CurrentPassword, s.st.GetSetting("admin_password_hash", "")) {
		writeErr(w, http.StatusBadRequest, "Current password is incorrect")
		return
	}
	if len(req.NewPassword) < 6 {
		writeErr(w, http.StatusBadRequest, "New password must be at least 6 characters")
		return
	}
	newUser := strings.TrimSpace(req.NewUsername)
	if newUser == "" {
		newUser = currentUser
	}
	if err := s.st.UpdateAdminCredentials(newUser, req.NewPassword); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tok, _ := s.st.CreateSession(newUser, clientIP(r), s.st.GetPanelConfig().SessionTTLHours)
	http.SetCookie(w, &http.Cookie{
		Name:     "spw_ui_session",
		Value:    tok,
		Path:     "/",
		MaxAge:   168 * 3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": newUser})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, username string) {
	sec, err := crypto.GenerateTOTPSecret()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.st.SetSetting("totp_pending_secret", sec)
	uri := crypto.TOTPURI("SPW-XUI", username, sec)
	writeJSON(w, http.StatusOK, map[string]any{"secret": sec, "uri": uri})
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	pending := s.st.GetSetting("totp_pending_secret", "")
	if pending == "" || !crypto.VerifyTOTP(pending, req.Code, time.Now()) {
		writeErr(w, http.StatusBadRequest, "Invalid 6-digit verification code")
		return
	}
	_ = s.st.SetSetting("totp_secret", pending)
	_ = s.st.SetSetting("totp_enabled", "1")
	_ = s.st.SetSetting("totp_pending_secret", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if !crypto.VerifyPassword(req.Password, s.st.GetSetting("admin_password_hash", "")) {
		writeErr(w, http.StatusBadRequest, "Password incorrect")
		return
	}
	_ = s.st.SetSetting("totp_enabled", "0")
	_ = s.st.SetSetting("totp_secret", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleQRSVG renders a 100% offline vector SVG QR code using rsc.io/qr (leaks nothing to external QR APIs).
func (s *Server) handleQRSVG(w http.ResponseWriter, r *http.Request) {
	text := r.URL.Query().Get("text")
	if text == "" {
		writeErr(w, http.StatusBadRequest, "Missing text parameter")
		return
	}
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	size := code.Size
	margin := 3
	dim := size + margin*2
	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, dim, dim)
	fmt.Fprintf(&sb, `<rect width="%d" height="%d" fill="#ffffff" rx="1.5"/>`, dim, dim)
	sb.WriteString(`<path fill="#0b1120" d="`)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&sb, "M%d,%dh1v1h-1z", x+margin, y+margin)
			}
		}
	}
	sb.WriteString(`"/></svg>`)
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "private, max-age=300")
	_, _ = w.Write([]byte(sb.String()))
}

func (s *Server) handleDashboard(w http.ResponseWriter) {
	inbounds, _ := s.st.ListInbounds()
	onlineMap := s.tracker.GetOnlineIPs()

	var activeIb, totalClients, activeClients, onlineClients int
	var totalUp, totalDown int64
	for _, ib := range inbounds {
		if ib.Enable {
			activeIb++
		}
		for _, c := range ib.Clients {
			totalClients++
			totalUp += c.UpBytes
			totalDown += c.DownBytes
			if c.Enable {
				activeClients++
			}
			if len(onlineMap[c.Email]) > 0 {
				onlineClients++
			}
		}
		if len(ib.Clients) == 0 {
			totalUp += ib.UpBytes
			totalDown += ib.DownBytes
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"system": ops.ReadSystemStats(),
		"xray":   s.xrayMgr.Status(),
		"totals": map[string]any{
			"inbounds":      len(inbounds),
			"activeInbounds": activeIb,
			"clients":       totalClients,
			"activeClients": activeClients,
			"onlineClients": onlineClients,
			"totalUp":       totalUp,
			"totalDown":     totalDown,
		},
		"onlineMap": onlineMap,
	})
}

type clientView struct {
	store.Client
	OnlineIPs []string `json:"onlineIps"`
	ShareURI  string   `json:"shareUri"`
	SubURL    string   `json:"subUrl"`
}

type inboundView struct {
	store.Inbound
	ClientViews []clientView `json:"clientViews"`
}

func (s *Server) handleListInbounds(w http.ResponseWriter, r *http.Request) {
	inbounds, err := s.st.ListInbounds()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	onlineMap := s.tracker.GetOnlineIPs()
	reqHost := requestHostname(r)
	subBase := s.publicSubPrefix(r)

	views := make([]inboundView, 0, len(inbounds))
	for _, ib := range inbounds {
		cv := make([]clientView, 0, len(ib.Clients))
		for _, c := range ib.Clients {
			ips := onlineMap[c.Email]
			if ips == nil {
				ips = []string{}
			}
			subURL := ""
			if c.SubID != "" {
				subURL = subBase + c.SubID
			}
			cv = append(cv, clientView{
				Client:    c,
				OnlineIPs: ips,
				ShareURI:  sub.BuildShareURI(ib, c, reqHost),
				SubURL:    subURL,
			})
		}
		views = append(views, inboundView{
			Inbound:     ib,
			ClientViews: cv,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": views})
}

func (s *Server) handleCreateInbound(w http.ResponseWriter, r *http.Request) {
	var ib store.Inbound
	if err := json.NewDecoder(r.Body).Decode(&ib); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid inbound JSON: "+err.Error())
		return
	}
	if err := s.st.CreateInbound(&ib); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.xrayMgr.Restart()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "inbound": ib})
}

func (s *Server) handleInboundSubroutes(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.Split(strings.Trim(tail, "/"), "/")
	id, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid inbound ID")
		return
	}
	if len(parts) == 2 && parts[1] == "reset-traffic" && r.Method == http.MethodPost {
		if err := s.st.ResetInboundTraffic(id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	switch r.Method {
	case http.MethodPut:
		var ib store.Inbound
		if err := json.NewDecoder(r.Body).Decode(&ib); err != nil {
			writeErr(w, http.StatusBadRequest, "Invalid JSON")
			return
		}
		ib.ID = id
		if err := s.st.UpdateInbound(&ib); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.xrayMgr.Restart()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case http.MethodDelete:
		if err := s.st.DeleteInbound(id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.xrayMgr.Restart()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleAddClient(w http.ResponseWriter, r *http.Request) {
	var c store.Client
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid client JSON")
		return
	}
	if err := s.st.AddClient(&c); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.xrayMgr.Restart()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "client": c})
}

func (s *Server) handleClientSubroutes(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.Split(strings.Trim(tail, "/"), "/")
	id, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid client ID")
		return
	}
	if len(parts) == 2 && parts[1] == "reset-traffic" && r.Method == http.MethodPost {
		if err := s.st.ResetClientTraffic(id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	switch r.Method {
	case http.MethodPut:
		var c store.Client
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			writeErr(w, http.StatusBadRequest, "Invalid JSON")
			return
		}
		c.ID = id
		if err := s.st.UpdateClient(&c); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.xrayMgr.Restart()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case http.MethodDelete:
		if err := s.st.DeleteClient(id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.xrayMgr.Restart()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handlePreviewXrayConfig(w http.ResponseWriter) {
	inbounds, err := s.st.ListInbounds()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	raw, err := xray.BuildConfig(s.paths, inbounds, s.st.GetRoutingConfig())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": string(raw)})
}

func (s *Server) handleXrayLogs(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("type")
	target := s.paths.XrayErrorLog
	if kind == "access" {
		target = s.paths.XrayAccessLog
	}
	lines := tailFileLines(target, 120)
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines, "path": target})
}

func (s *Server) handleActivityOverview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	hours, _ := strconv.Atoi(q.Get("hours"))
	if hours <= 0 {
		hours = 24
	}
	hideNoise := q.Get("hide_noise") != "0"
	ov, err := s.tracker.QueryOverview(hours, q.Get("client"), q.Get("search"), q.Get("action"), hideNoise, 250)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleActivityCSV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	hours, _ := strconv.Atoi(q.Get("hours"))
	if hours <= 0 {
		hours = 720
	}
	csvBytes, err := s.tracker.ExportCSV(hours, q.Get("client"), q.Get("search"), q.Get("hide_noise") != "0")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	fname := fmt.Sprintf("spw_xui_activity_%s.csv", time.Now().UTC().Format("20060102_150405"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	_, _ = w.Write(csvBytes)
}

func (s *Server) handleSaveRouting(w http.ResponseWriter, r *http.Request) {
	var cfg store.RoutingConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid routing JSON")
		return
	}
	if err := s.st.SaveRoutingConfig(cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.xrayMgr.Restart(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSavePanelConfig(w http.ResponseWriter, r *http.Request) {
	var cfg store.PanelConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid panel config JSON")
		return
	}
	cfg.BasePath = normalizeBasePath(cfg.BasePath)
	if err := s.st.SavePanelConfig(cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"basePath": cfg.BasePath,
		"note":     "BasePath applies immediately; ListenPort / TLS certificate changes apply on service restart.",
	})
}

func (s *Server) handleIssueSelfSigned(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain       string `json:"domain"`
		ApplyToPanel bool   `json:"applyToPanel"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	certPath, keyPath, err := ops.IssueSelfSigned(s.paths.CertDir, req.Domain)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ApplyToPanel {
		pc := s.st.GetPanelConfig()
		pc.CertFile = certPath
		pc.KeyFile = keyPath
		_ = s.st.SavePanelConfig(pc)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "certFile": certPath, "keyFile": keyPath})
}

func (s *Server) handleIssueLetsEncrypt(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain       string `json:"domain"`
		Email        string `json:"email"`
		CFToken      string `json:"cfToken"`
		ApplyToPanel bool   `json:"applyToPanel"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	certPath, keyPath, err := ops.IssueLetsEncrypt(s.paths.CertDir, req.Domain, req.Email, req.CFToken)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ApplyToPanel {
		pc := s.st.GetPanelConfig()
		pc.CertFile = certPath
		pc.KeyFile = keyPath
		_ = s.st.SavePanelConfig(pc)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "certFile": certPath, "keyFile": keyPath})
}

func (s *Server) handleDownloadBackup(w http.ResponseWriter) {
	tmpFile := filepath.Join(os.TempDir(), fmt.Sprintf("spw-ui-%d.db", time.Now().UnixNano()))
	defer os.Remove(tmpFile)
	escaped := strings.ReplaceAll(tmpFile, "'", "''")
	if _, err := s.st.RawDB().Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	data, err := os.ReadFile(tmpFile)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	fname := fmt.Sprintf("spw-ui-backup-%s.db", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	_, _ = w.Write(data)
}

func (s *Server) handleImport3XUI(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "Expected multipart upload of x-ui.db")
		return
	}
	file, _, err := r.FormFile("db")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Missing 'db' file field")
		return
	}
	defer file.Close()

	tmpFile := filepath.Join(os.TempDir(), fmt.Sprintf("import-3xui-%d.db", time.Now().UnixNano()))
	defer os.Remove(tmpFile)

	out, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := io.Copy(out, file); err != nil {
		out.Close()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out.Close()

	summary, err := s.st.ImportFrom3XUI(tmpFile)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.xrayMgr.Restart()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "summary": summary})
}

func (s *Server) handlePublicSubscription(w http.ResponseWriter, r *http.Request, subID string) {
	if subID == "" {
		http.NotFound(w, r)
		return
	}
	matched, err := s.st.ListClientsBySubID(subID)
	if err != nil || len(matched) == 0 {
		http.NotFound(w, r)
		return
	}
	pairs := make([]sub.Pair, 0, len(matched))
	for _, m := range matched {
		pairs = append(pairs, sub.Pair{Client: m.Client, Inbound: m.Inbound})
	}

	reqHost := requestHostname(r)
	w.Header().Set("Subscription-Userinfo", sub.UserinfoHeader(pairs))
	w.Header().Set("Profile-Update-Interval", "6")
	w.Header().Set("Profile-Title", "SPW X-UI")

	format := strings.ToLower(r.URL.Query().Get("format"))
	ua := strings.ToLower(r.Header.Get("User-Agent"))
	accept := strings.ToLower(r.Header.Get("Accept"))

	switch {
	case format == "clash" || strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo") || strings.Contains(ua, "stash"):
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = w.Write([]byte(sub.BuildClashMetaYAML(pairs, reqHost)))
	case format == "singbox" || strings.Contains(ua, "sing-box") || strings.Contains(ua, "sfi") || strings.Contains(ua, "sfa"):
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(sub.BuildSingBoxJSON(pairs, reqHost)))
	case r.URL.Query().Get("raw") != "1" && strings.Contains(accept, "text/html") && !strings.Contains(ua, "v2ray") && !strings.Contains(ua, "hiddify") && !strings.Contains(ua, "shadowrocket"):
		fullURL := s.publicSubPrefix(r) + subID
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(sub.BuildBrowserPortalHTML(fullURL, pairs, reqHost)))
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(sub.BuildBase64Sub(pairs, reqHost)))
	}
}

// -----------------------
// HELPERS
// -----------------------

func (s *Server) checkSession(r *http.Request) (string, bool) {
	c, err := r.Cookie("spw_ui_session")
	if err != nil {
		return "", false
	}
	return s.st.ValidateSession(c.Value)
}

func (s *Server) isRateLimited(ip string) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	cutoff := time.Now().Unix() - 300
	var valid []int64
	for _, ts := range s.loginFail[ip] {
		if ts >= cutoff {
			valid = append(valid, ts)
		}
	}
	s.loginFail[ip] = valid
	return len(valid) >= 8
}

func (s *Server) recordLoginFailure(ip string) {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	s.loginFail[ip] = append(s.loginFail[ip], time.Now().Unix())
}

func (s *Server) clearLoginFailures(ip string) {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	delete(s.loginFail, ip)
}

func (s *Server) publicSubPrefix(r *http.Request) string {
	pc := s.st.GetPanelConfig()
	subPath := normalizeSlashPrefix(pc.SubPath, "/sub/")
	if strings.TrimSpace(pc.PublicSubBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(pc.PublicSubBaseURL), "/") + subPath
	}
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s%s", scheme, r.Host, subPath)
}

func requestHostname(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.Host); err == nil && h != "" {
		return h
	}
	return r.Host
}

func clientIP(r *http.Request) string {
	if cf := r.Header.Get("CF-Connecting-IP"); cf != "" {
		return strings.TrimSpace(cf)
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func normalizeBasePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return "/"
	}
	return "/" + strings.Trim(p, "/") + "/"
}

func normalizeSlashPrefix(p, def string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return def
	}
	return "/" + strings.Trim(p, "/") + "/"
}

func tailFileLines(path string, maxLines int) []string {
	fh, err := os.Open(path)
	if err != nil {
		return []string{}
	}
	defer fh.Close()
	info, err := fh.Stat()
	if err != nil || info.Size() == 0 {
		return []string{}
	}
	readBytes := info.Size()
	const maxRead = 64 * 1024
	if readBytes > maxRead {
		readBytes = maxRead
	}
	_, _ = fh.Seek(info.Size()-readBytes, io.SeekStart)
	buf := make([]byte, readBytes)
	n, _ := fh.Read(buf)
	lines := strings.Split(strings.TrimRight(string(bytes.Trim(buf[:n], "\x00")), "\r\n"), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"detail": msg})
}

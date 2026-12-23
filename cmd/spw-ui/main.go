package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SPW-SL/SPW-XUI/internal/activity"
	"github.com/SPW-SL/SPW-XUI/internal/config"
	"github.com/SPW-SL/SPW-XUI/internal/crypto"
	"github.com/SPW-SL/SPW-XUI/internal/ops"
	"github.com/SPW-SL/SPW-XUI/internal/store"
	"github.com/SPW-SL/SPW-XUI/internal/web"
	"github.com/SPW-SL/SPW-XUI/internal/xray"
)

func main() {
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}

	switch cmd {
	case "run":
		runDaemon()
	case "setting":
		runSettingCLI(os.Args[2:])
	case "migrate":
		runMigrateCLI(os.Args[2:])
	case "xray-install":
		runXrayInstallCLI(os.Args[2:])
	case "ssl":
		runSSLCLI(os.Args[2:])
	case "reality":
		kp, err := crypto.GenerateRealityKeyPair()
		if err != nil {
			log.Fatalf("error: %v", err)
		}
		sid, _ := crypto.RandomHex(4)
		fmt.Printf("PrivateKey: %s\nPublicKey:  %s\nShortID:    %s\n", kp.PrivateKey, kp.PublicKey, sid)
	case "version", "-v", "--version":
		fmt.Printf("%s v%s\n", config.AppName, config.Version)
	default:
		printUsage()
		os.Exit(1)
	}
}

func runDaemon() {
	paths := config.LoadPaths()
	st, err := store.Open(paths.DBPath)
	if err != nil {
		log.Fatalf("[SPW-XUI] Failed opening database %s: %v", paths.DBPath, err)
	}
	defer st.Close()

	xrayMgr := xray.NewManager(paths, st)
	if xrayMgr.BinaryExists() {
		if err := xrayMgr.Start(); err != nil {
			log.Printf("[SPW-XUI] Xray initial start warning: %v", err)
		} else {
			log.Printf("[SPW-XUI] Xray-core %s started", xrayMgr.GetVersion())
		}
	} else {
		log.Printf("[SPW-XUI] Xray binary not yet installed at %s (install via Web UI or `spw-ui xray-install`)", paths.XrayBin)
	}

	tracker := activity.NewTracker(st, paths.XrayAccessLog)
	tracker.Start()

	srv := web.NewServer(paths, st, xrayMgr, tracker)
	srv.StartBackgroundJobs()

	panelCfg := st.GetPanelConfig()
	addr := fmt.Sprintf("%s:%d", panelCfg.ListenIP, panelCfg.ListenPort)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}

	useTLS := false
	if panelCfg.CertFile != "" && panelCfg.KeyFile != "" {
		if _, err1 := os.Stat(panelCfg.CertFile); err1 == nil {
			if _, err2 := os.Stat(panelCfg.KeyFile); err2 == nil {
				useTLS = true
			}
		}
	}

	go func() {
		scheme := "http"
		if useTLS {
			scheme = "https"
		}
		log.Printf("[SPW-XUI] v%s listening on %s://%s%s", config.Version, scheme, addr, panelCfg.BasePath)
		var serveErr error
		if useTLS {
			serveErr = httpSrv.ListenAndServeTLS(panelCfg.CertFile, panelCfg.KeyFile)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			log.Fatalf("[SPW-XUI] HTTP server error: %v", serveErr)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("[SPW-XUI] Shutting down gracefully...")
	srv.Stop()
	tracker.Stop()
	_ = xrayMgr.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}

func runSettingCLI(args []string) {
	fs := flag.NewFlagSet("setting", flag.ExitOnError)
	username := fs.String("username", "", "Set admin username")
	password := fs.String("password", "", "Set admin password")
	port := fs.Int("port", 0, "Set panel listen port")
	basePath := fs.String("webBasePath", "", "Set panel secret web base path (e.g. / or /spwpanel/)")
	certFile := fs.String("cert", "", "Set panel TLS certificate file")
	keyFile := fs.String("key", "", "Set panel TLS private key file")
	disableTOTP := fs.Bool("disable-totp", false, "Disable 2FA Authenticator")
	show := fs.Bool("show", false, "Display current panel settings")
	_ = fs.Parse(args)

	paths := config.LoadPaths()
	st, err := store.Open(paths.DBPath)
	if err != nil {
		log.Fatalf("error opening database: %v", err)
	}
	defer st.Close()

	pc := st.GetPanelConfig()
	changed := false

	if *username != "" || *password != "" {
		u := *username
		if u == "" {
			u = st.GetSetting("admin_username", "admin")
		}
		pw := *password
		if pw == "" {
			log.Fatalf("--password is required when updating credentials")
		}
		if err := st.UpdateAdminCredentials(u, pw); err != nil {
			log.Fatalf("failed updating credentials: %v", err)
		}
		fmt.Printf("Updated admin credentials (username: %s)\n", u)
	}

	if *port > 0 && *port <= 65535 {
		pc.ListenPort = *port
		changed = true
	}
	if *basePath != "" {
		pc.BasePath = *basePath
		changed = true
	}
	if *certFile != "" || *keyFile != "" {
		pc.CertFile = *certFile
		pc.KeyFile = *keyFile
		changed = true
	}
	if changed {
		if err := st.SavePanelConfig(pc); err != nil {
			log.Fatalf("failed saving panel config: %v", err)
		}
		fmt.Println("Saved panel network/TLS settings.")
	}
	if *disableTOTP {
		_ = st.SetSetting("totp_enabled", "0")
		_ = st.SetSetting("totp_secret", "")
		fmt.Println("2FA Authenticator disabled.")
	}
	if *show || (!changed && *username == "" && *password == "" && !*disableTOTP) {
		pc = st.GetPanelConfig()
		fmt.Printf("Admin Username : %s\n", st.GetSetting("admin_username", "admin"))
		fmt.Printf("2FA Enabled    : %v\n", st.GetSetting("totp_enabled", "0") == "1")
		fmt.Printf("Listen Address : %s:%d\n", pc.ListenIP, pc.ListenPort)
		fmt.Printf("Web BasePath   : %s\n", pc.BasePath)
		fmt.Printf("Sub Endpoint   : %s\n", pc.SubPath)
		fmt.Printf("TLS Cert File  : %s\n", pc.CertFile)
		fmt.Printf("Database Path  : %s\n", paths.DBPath)
	}
}

func runMigrateCLI(args []string) {
	fs := flag.NewFlagSet("migrate", flag.ExitOnError)
	from := fs.String("from", "/etc/x-ui/x-ui.db", "Path to 3x-ui / x-ui SQLite database")
	_ = fs.Parse(args)

	paths := config.LoadPaths()
	st, err := store.Open(paths.DBPath)
	if err != nil {
		log.Fatalf("error opening database: %v", err)
	}
	defer st.Close()

	sum, err := st.ImportFrom3XUI(*from)
	if err != nil {
		log.Fatalf("migration failed: %v", err)
	}
	fmt.Printf("Migration complete! Imported %d inbound(s) and %d client(s) (skipped %d duplicate port(s), %d duplicate email(s)).\n",
		sum.InboundsImported, sum.ClientsImported, sum.InboundsSkipped, sum.ClientsSkipped)
}

func runXrayInstallCLI(args []string) {
	fs := flag.NewFlagSet("xray-install", flag.ExitOnError)
	ver := fs.String("version", "latest", "Xray-core release tag (e.g. latest or v24.12.31)")
	_ = fs.Parse(args)

	paths := config.LoadPaths()
	st, err := store.Open(paths.DBPath)
	if err != nil {
		log.Fatalf("error opening database: %v", err)
	}
	defer st.Close()

	mgr := xray.NewManager(paths, st)
	fmt.Printf("Downloading and installing Xray-core (%s) to %s...\n", *ver, paths.BinDir)
	if err := mgr.InstallVersion(*ver); err != nil {
		log.Fatalf("Xray install failed: %v", err)
	}
	_ = mgr.Stop()
	fmt.Printf("Installed Xray-core %s successfully!\n", mgr.GetVersion())
}

func runSSLCLI(args []string) {
	fs := flag.NewFlagSet("ssl", flag.ExitOnError)
	mode := fs.String("mode", "self-signed", "self-signed or letsencrypt")
	domain := fs.String("domain", "spw-ui.local", "Domain name or IP")
	email := fs.String("email", "", "ACME account email")
	cfToken := fs.String("cf-token", "", "Optional Cloudflare DNS API token")
	apply := fs.Bool("apply", true, "Apply issued certificate to SPW X-UI panel")
	_ = fs.Parse(args)

	paths := config.LoadPaths()
	st, err := store.Open(paths.DBPath)
	if err != nil {
		log.Fatalf("error opening database: %v", err)
	}
	defer st.Close()

	var certPath, keyPath string
	if *mode == "letsencrypt" {
		certPath, keyPath, err = ops.IssueLetsEncrypt(paths.CertDir, *domain, *email, *cfToken)
	} else {
		certPath, keyPath, err = ops.IssueSelfSigned(paths.CertDir, *domain)
	}
	if err != nil {
		log.Fatalf("SSL issuance failed: %v", err)
	}
	fmt.Printf("Certificate: %s\nPrivate Key: %s\n", certPath, keyPath)
	if *apply {
		pc := st.GetPanelConfig()
		pc.CertFile = certPath
		pc.KeyFile = keyPath
		_ = st.SavePanelConfig(pc)
		fmt.Println("Applied TLS certificate to panel configuration.")
	}
}

func printUsage() {
	fmt.Printf(`%s v%s — Command Line Interface

Usage:
  spw-ui-bin run                                   Start web panel & Xray supervisor daemon
  spw-ui-bin setting --show                        Show current panel settings
  spw-ui-bin setting --username u --password p     Reset admin credentials
  spw-ui-bin setting --port 2053 --webBasePath /   Update panel port or secret path
  spw-ui-bin setting --disable-totp                Disable 2FA Authenticator
  spw-ui-bin migrate --from /etc/x-ui/x-ui.db      Import inbounds & clients from 3x-ui
  spw-ui-bin xray-install --version latest         Download & install official Xray-core
  spw-ui-bin ssl --mode self-signed --domain IP    Generate TLS certificate
  spw-ui-bin reality                               Generate X25519 Reality keypair
  spw-ui-bin version                               Print version
`, config.AppName, config.Version)
}

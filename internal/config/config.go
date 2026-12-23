package config

import (
	"os"
	"path/filepath"
	"runtime"
)

const (
	AppName    = "SPW X-UI"
	CLICommand = "spw-ui"
	Version    = "1.0.0"
	RepoSlug   = "SPW-SL/SPW-XUI"
)

type Paths struct {
	DataDir       string
	BinDir        string
	LogDir        string
	CertDir       string
	DBPath        string
	XrayBin       string
	XrayConfig    string
	XrayAccessLog string
	XrayErrorLog  string
}

func LoadPaths() Paths {
	dataDir := envOr("SPW_UI_DATA_DIR", defaultDataDir())
	binDir := envOr("SPW_UI_BIN_DIR", defaultBinDir())
	logDir := envOr("SPW_UI_LOG_DIR", defaultLogDir())
	certDir := envOr("SPW_UI_CERT_DIR", filepath.Join(dataDir, "certs"))

	for _, d := range []string{dataDir, binDir, logDir, certDir} {
		_ = os.MkdirAll(d, 0o750)
	}

	xrayExe := "xray"
	if runtime.GOOS == "windows" {
		xrayExe = "xray.exe"
	}

	return Paths{
		DataDir:       dataDir,
		BinDir:        binDir,
		LogDir:        logDir,
		CertDir:       certDir,
		DBPath:        envOr("SPW_UI_DB_PATH", filepath.Join(dataDir, "spw-ui.db")),
		XrayBin:       envOr("SPW_UI_XRAY_BIN", filepath.Join(binDir, xrayExe)),
		XrayConfig:    filepath.Join(binDir, "config.json"),
		XrayAccessLog: envOr("SPW_UI_ACCESS_LOG", filepath.Join(logDir, "access.log")),
		XrayErrorLog:  envOr("SPW_UI_ERROR_LOG", filepath.Join(logDir, "error.log")),
	}
}

func defaultDataDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(".", "data")
	}
	return "/etc/spw-ui"
}

func defaultBinDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(".", "bin")
	}
	return "/usr/local/spw-ui/bin"
}

func defaultLogDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(".", "logs")
	}
	return "/var/log/spw-ui"
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

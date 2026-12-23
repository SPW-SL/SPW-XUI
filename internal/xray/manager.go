package xray

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/SPW-SL/SPW-XUI/internal/config"
	"github.com/SPW-SL/SPW-XUI/internal/store"
)

type Status struct {
	Running     bool   `json:"running"`
	Version     string `json:"version"`
	PID         int    `json:"pid"`
	StartedAt   int64  `json:"startedAt"`
	LastError   string `json:"lastError"`
	BinaryFound bool   `json:"binaryFound"`
}

type Manager struct {
	paths     config.Paths
	st        *store.Store
	mu        sync.Mutex
	cmd       *exec.Cmd
	running   bool
	startedAt int64
	lastErr   string
	wantRun   bool
}

func NewManager(paths config.Paths, st *store.Store) *Manager {
	return &Manager{
		paths: paths,
		st:    st,
	}
}

func (m *Manager) BinaryExists() bool {
	info, err := os.Stat(m.paths.XrayBin)
	return err == nil && !info.IsDir()
}

func (m *Manager) GetVersion() string {
	if !m.BinaryExists() {
		return "not installed"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, m.paths.XrayBin, "version").Output()
	if err != nil {
		return "unknown"
	}
	firstLine := strings.Split(strings.TrimSpace(string(out)), "\n")[0]
	// e.g. "Xray 24.12.31 (Xray, Penetrates Everything.) ..."
	fields := strings.Fields(firstLine)
	if len(fields) >= 2 {
		return fields[1]
	}
	return firstLine
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	pid := 0
	if m.running && m.cmd != nil && m.cmd.Process != nil {
		pid = m.cmd.Process.Pid
	}
	return Status{
		Running:     m.running,
		Version:     m.GetVersion(),
		PID:         pid,
		StartedAt:   m.startedAt,
		LastError:   m.lastErr,
		BinaryFound: m.BinaryExists(),
	}
}

// WriteAndValidateConfig builds Xray config.json from DB and validates it with `xray run -test` if binary is installed.
func (m *Manager) WriteAndValidateConfig() ([]byte, error) {
	inbounds, err := m.st.ListInbounds()
	if err != nil {
		return nil, err
	}
	routing := m.st.GetRoutingConfig()
	cfgBytes, err := BuildConfig(m.paths, inbounds, routing)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(m.paths.XrayConfig), 0o750); err != nil {
		return nil, err
	}
	tmpCfg := m.paths.XrayConfig + ".tmp"
	if err := os.WriteFile(tmpCfg, cfgBytes, 0o600); err != nil {
		return nil, err
	}

	if m.BinaryExists() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, m.paths.XrayBin, "run", "-test", "-c", tmpCfg)
		cmd.Dir = m.paths.BinDir
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.Remove(tmpCfg)
			return nil, fmt.Errorf("xray config validation failed: %s", strings.TrimSpace(string(out)))
		}
	}

	if err := os.Rename(tmpCfg, m.paths.XrayConfig); err != nil {
		return nil, err
	}
	return cfgBytes, nil
}

func (m *Manager) Start() error {
	if _, err := m.WriteAndValidateConfig(); err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	if !m.BinaryExists() {
		m.mu.Lock()
		m.lastErr = "xray binary not found in " + m.paths.XrayBin
		m.mu.Unlock()
		return errors.New(m.lastErr)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.wantRun = true
	if m.running {
		return nil
	}
	return m.spawnLocked()
}

func (m *Manager) Stop() error {
	m.mu.Lock()
	m.wantRun = false
	cmd := m.cmd
	running := m.running
	m.mu.Unlock()

	if running && cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	return nil
}

func (m *Manager) Restart() error {
	if _, err := m.WriteAndValidateConfig(); err != nil {
		return err
	}
	if !m.BinaryExists() {
		return nil
	}

	m.mu.Lock()
	m.wantRun = true
	oldCmd := m.cmd
	wasRunning := m.running
	m.mu.Unlock()

	if wasRunning && oldCmd != nil && oldCmd.Process != nil {
		_ = oldCmd.Process.Kill()
		// Wait briefly for socket port release
		for i := 0; i < 25; i++ {
			time.Sleep(80 * time.Millisecond)
			m.mu.Lock()
			stillOld := m.running && m.cmd == oldCmd
			m.mu.Unlock()
			if !stillOld {
				break
			}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return nil
	}
	return m.spawnLocked()
}

func (m *Manager) spawnLocked() error {
	cmd := exec.Command(m.paths.XrayBin, "run", "-c", m.paths.XrayConfig)
	cmd.Dir = m.paths.BinDir
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		m.lastErr = err.Error()
		m.running = false
		return err
	}
	m.cmd = cmd
	m.running = true
	m.startedAt = time.Now().Unix()
	m.lastErr = ""

	go func(c *exec.Cmd) {
		err := c.Wait()
		m.mu.Lock()
		if m.cmd == c {
			m.running = false
			if err != nil && m.wantRun {
				errTxt := strings.TrimSpace(stderrBuf.String())
				if errTxt == "" {
					errTxt = err.Error()
				}
				if len(errTxt) > 300 {
					errTxt = errTxt[len(errTxt)-300:]
				}
				m.lastErr = errTxt
			}
		}
		shouldRestart := m.wantRun
		m.mu.Unlock()

		if shouldRestart {
			time.Sleep(3 * time.Second)
			m.mu.Lock()
			if m.wantRun && !m.running && m.BinaryExists() {
				_ = m.spawnLocked()
			}
			m.mu.Unlock()
		}
	}(cmd)

	return nil
}

// CollectStatsOnce polls Xray gRPC traffic deltas and applies quota/expiry enforcement.
func (m *Manager) CollectStatsOnce() ([]string, error) {
	m.mu.Lock()
	isRunning := m.running
	m.mu.Unlock()

	var delta store.TrafficDelta
	if isRunning && m.BinaryExists() {
		d, err := QueryTrafficDelta(m.paths.XrayBin, StatsAPIPort)
		if err == nil {
			delta = d
		}
	}

	needsReload, depleted, err := m.st.ApplyTrafficAndEnforceQuotas(delta)
	if err != nil {
		return nil, err
	}
	if needsReload && isRunning {
		_ = m.Restart()
	}
	return depleted, nil
}

// ListGitHubReleases fetches recent official XTLS/Xray-core version tags.
func (m *Manager) ListGitHubReleases() ([]string, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, _ := http.NewRequest("GET", "https://api.github.com/repos/XTLS/Xray-core/releases?per_page=12", nil)
	req.Header.Set("User-Agent", "SPW-XUI/"+config.Version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("github api returned status %d", resp.StatusCode)
	}
	var releases []struct {
		TagName    string `json:"tag_name"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return nil, err
	}
	var tags []string
	for _, r := range releases {
		if r.TagName != "" {
			tags = append(tags, r.TagName)
		}
	}
	return tags, nil
}

// InstallVersion downloads and extracts the requested XTLS/Xray-core release (or "latest") for the current OS/arch.
func (m *Manager) InstallVersion(tag string) error {
	assetName, err := xrayAssetName()
	if err != nil {
		return err
	}
	var dlURL string
	if tag == "" || tag == "latest" {
		dlURL = fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/latest/download/%s", assetName)
	} else {
		if !strings.HasPrefix(tag, "v") {
			tag = "v" + tag
		}
		dlURL = fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/%s/%s", tag, assetName)
	}

	client := &http.Client{Timeout: 180 * time.Second}
	resp, err := client.Get(dlURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("failed downloading %s: HTTP %d", dlURL, resp.StatusCode)
	}

	zipBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return err
	}

	_ = m.Stop()
	time.Sleep(300 * time.Millisecond)

	if err := os.MkdirAll(m.paths.BinDir, 0o755); err != nil {
		return err
	}

	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		if base != "xray" && base != "xray.exe" && base != "geoip.dat" && base != "geosite.dat" {
			continue
		}
		dst := filepath.Join(m.paths.BinDir, base)
		if base == "xray" || base == "xray.exe" {
			dst = m.paths.XrayBin
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		tmpDst := dst + ".new"
		outFile, err := os.OpenFile(tmpDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(outFile, rc)
		outFile.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
		_ = os.Remove(dst)
		if err := os.Rename(tmpDst, dst); err != nil {
			return err
		}
	}

	return m.Start()
}

func xrayAssetName() (string, error) {
	switch runtime.GOOS {
	case "linux":
		switch runtime.GOARCH {
		case "amd64":
			return "Xray-linux-64.zip", nil
		case "arm64":
			return "Xray-linux-arm64-v8a.zip", nil
		case "arm":
			return "Xray-linux-arm32-v7a.zip", nil
		}
	case "windows":
		if runtime.GOARCH == "amd64" {
			return "Xray-windows-64.zip", nil
		}
	case "darwin":
		if runtime.GOARCH == "arm64" {
			return "Xray-macos-arm64-v8a.zip", nil
		}
		return "Xray-macos-64.zip", nil
	}
	return "", fmt.Errorf("unsupported platform %s/%s for automatic Xray download", runtime.GOOS, runtime.GOARCH)
}

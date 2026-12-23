package ops

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/SPW-SL/SPW-XUI/internal/crypto"
)

type CertInfo struct {
	CertPath      string   `json:"certPath"`
	KeyPath       string   `json:"keyPath"`
	Exists        bool     `json:"exists"`
	Subject       string   `json:"subject"`
	Issuer        string   `json:"issuer"`
	DNSNames      []string `json:"dnsNames"`
	NotAfter      int64    `json:"notAfter"`
	DaysRemaining int      `json:"daysRemaining"`
}

func InspectCertificate(certPath, keyPath string) CertInfo {
	info := CertInfo{CertPath: certPath, KeyPath: keyPath}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return info
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return info
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return info
	}
	info.Exists = true
	info.Subject = cert.Subject.CommonName
	info.Issuer = cert.Issuer.CommonName
	info.DNSNames = cert.DNSNames
	info.NotAfter = cert.NotAfter.Unix()
	info.DaysRemaining = int(time.Until(cert.NotAfter).Hours() / 24)
	return info
}

func IssueSelfSigned(certDir, domain string) (string, string, error) {
	safe := sanitizeDomain(domain)
	if safe == "" {
		safe = "selfsigned"
	}
	certPath := filepath.Join(certDir, safe, "fullchain.pem")
	keyPath := filepath.Join(certDir, safe, "privkey.pem")
	if err := crypto.GenerateSelfSignedCert(domain, certPath, keyPath); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

// IssueLetsEncrypt issues a certificate via acme.sh (either standalone HTTP-80 or Cloudflare DNS API token).
func IssueLetsEncrypt(certDir, domain, email, cfToken string) (string, string, error) {
	safe := sanitizeDomain(domain)
	if safe == "" {
		return "", "", errors.New("invalid domain name")
	}
	home, _ := os.UserHomeDir()
	acmeBin := filepath.Join(home, ".acme.sh", "acme.sh")
	if _, err := os.Stat(acmeBin); err != nil {
		// Install acme.sh automatically on Linux if missing
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		acctEmail := email
		if acctEmail == "" {
			acctEmail = "admin@" + safe
		}
		installCmd := exec.CommandContext(ctx, "sh", "-c", fmt.Sprintf("curl -fsSL https://get.acme.sh | sh -s email=%s", acctEmail))
		if out, err := installCmd.CombinedOutput(); err != nil {
			return "", "", fmt.Errorf("acme.sh install failed: %s", strings.TrimSpace(string(out)))
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	var issueCmd *exec.Cmd
	if strings.TrimSpace(cfToken) != "" {
		issueCmd = exec.CommandContext(ctx, acmeBin, "--issue", "--dns", "dns_cf", "-d", safe, "--keylength", "ec-256", "--server", "letsencrypt", "--force")
		issueCmd.Env = append(os.Environ(), "CF_Token="+strings.TrimSpace(cfToken))
	} else {
		issueCmd = exec.CommandContext(ctx, acmeBin, "--issue", "--standalone", "-d", safe, "--keylength", "ec-256", "--server", "letsencrypt", "--force")
	}
	if out, err := issueCmd.CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("acme.sh issue failed: %s", strings.TrimSpace(string(out)))
	}

	outDir := filepath.Join(certDir, safe)
	_ = os.MkdirAll(outDir, 0o750)
	certPath := filepath.Join(outDir, "fullchain.pem")
	keyPath := filepath.Join(outDir, "privkey.pem")

	instCmd := exec.CommandContext(ctx, acmeBin, "--install-cert", "-d", safe, "--ecc",
		"--key-file", keyPath, "--fullchain-file", certPath)
	if out, err := instCmd.CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("acme.sh install-cert failed: %s", strings.TrimSpace(string(out)))
	}
	return certPath, keyPath, nil
}

func sanitizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	for _, r := range d {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-') {
			return ""
		}
	}
	return d
}

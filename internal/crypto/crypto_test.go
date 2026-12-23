package crypto

import (
	"encoding/base32"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

func TestPasswordHashAndVerify(t *testing.T) {
	h, err := HashPassword("SudoSecret#2026")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	if !VerifyPassword("SudoSecret#2026", h) {
		t.Fatalf("expected valid password to verify")
	}
	if VerifyPassword("wrong", h) {
		t.Fatalf("expected wrong password to fail")
	}
}

func TestGenerateRealityKeyPair(t *testing.T) {
	kp, err := GenerateRealityKeyPair()
	if err != nil {
		t.Fatalf("GenerateRealityKeyPair error: %v", err)
	}
	priv, err := base64.RawURLEncoding.DecodeString(kp.PrivateKey)
	if err != nil || len(priv) != 32 {
		t.Fatalf("invalid private key length/encoding: %v len=%d", err, len(priv))
	}
	pub, err := base64.RawURLEncoding.DecodeString(kp.PublicKey)
	if err != nil || len(pub) != 32 {
		t.Fatalf("invalid public key length/encoding: %v len=%d", err, len(pub))
	}
	derivedPub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatalf("X25519 derive error: %v", err)
	}
	if base64.RawURLEncoding.EncodeToString(derivedPub) != kp.PublicKey {
		t.Fatalf("derived public key mismatch")
	}
}

func TestTOTPVerification(t *testing.T) {
	sec, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(sec)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	now := time.Unix(1700000000, 0)
	code := computeHOTP(key, uint64(now.Unix()/30))
	if !VerifyTOTP(sec, code, now) {
		t.Fatalf("expected valid TOTP code %s to verify", code)
	}
	if VerifyTOTP(sec, "000000", now) && code != "000000" {
		t.Fatalf("unexpected verification of wrong code")
	}
}

func TestSelfSignedCert(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "fullchain.pem")
	keyFile := filepath.Join(dir, "privkey.pem")
	if err := GenerateSelfSignedCert("panel.errorsudo.dev", certFile, keyFile); err != nil {
		t.Fatalf("GenerateSelfSignedCert failed: %v", err)
	}
}

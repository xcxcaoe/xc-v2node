package node

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
)

func TestGenerateSelfSslCertificateAndValidation(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "nested", "hysteria2151.cer")
	keyPath := filepath.Join(dir, "nested", "hysteria2151.key")

	if err := generateSelfSslCertificate("speedtest.net", certPath, keyPath); err != nil {
		t.Fatalf("generateSelfSslCertificate failed: %v", err)
	}

	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert failed: %v", err)
	}
	certBlock, _ := pem.Decode(certBytes)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		t.Fatalf("unexpected cert PEM block: %+v", certBlock)
	}

	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key failed: %v", err)
	}
	keyBlock, _ := pem.Decode(keyBytes)
	if keyBlock == nil || keyBlock.Type != "RSA PRIVATE KEY" {
		t.Fatalf("unexpected key PEM block type: %+v", keyBlock)
	}
	if _, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err != nil {
		t.Fatalf("parse RSA private key failed: %v", err)
	}

	if !isValidSelfCert(certPath, "speedtest.net") {
		t.Fatalf("expected cert to be valid for speedtest.net")
	}
	if isValidSelfCert(certPath, "other.example.com") {
		t.Fatalf("expected cert validation to fail on domain mismatch")
	}

	// Write an expired certificate and ensure isValidSelfCert returns false.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	expiredTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "speedtest.net"},
		DNSNames:     []string{"speedtest.net"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, expiredTmpl, expiredTmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	expiredPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, expiredPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if isValidSelfCert(certPath, "speedtest.net") {
		t.Fatalf("expected expired cert to be rejected")
	}
}

func TestRequestCertRemoteOverwritesOnChange(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "certs", "hysteria2151.cer")
	keyPath := filepath.Join(dir, "certs", "hysteria2151.key")

	c := &Controller{
		tag: "test",
		info: &panel.NodeInfo{
			Common: &panel.CommonNode{
				CertInfo: &panel.CertInfo{
					CertMode: "remote",
					CertFile: certPath,
					KeyFile:  keyPath,
					TlsCert:  "CERT-V1",
					TlsKey:   "KEY-V1",
				},
			},
		},
	}

	if err := c.requestCert(); err != nil {
		t.Fatalf("first remote requestCert failed: %v", err)
	}
	c.info.Common.CertInfo.TlsCert = "CERT-V2"
	c.info.Common.CertInfo.TlsKey = "KEY-V2"
	if err := c.requestCert(); err != nil {
		t.Fatalf("second remote requestCert failed: %v", err)
	}

	gotCert, _ := os.ReadFile(certPath)
	gotKey, _ := os.ReadFile(keyPath)
	if string(gotCert) != "CERT-V2" || string(gotKey) != "KEY-V2" {
		t.Fatalf("remote cert not updated: got (%q, %q)", string(gotCert), string(gotKey))
	}
}

package panel

import (
	"path/filepath"
	"testing"
)

func TestResolveCertPaths(t *testing.T) {
	tlsWithStaleFiles := TlsSettings{
		CertMode: "self",
		CertFile: "/etc/V2bXT/fullchain.cer",
		KeyFile:  "/etc/V2bXT/cert.key",
	}

	for _, mode := range []string{"self", "remote", "http", "dns"} {
		tls := tlsWithStaleFiles
		tls.CertMode = mode
		cf, kf := resolveCertPaths("/etc/v2node/certs/nskan.com", "hysteria2", 151, tls)
		wantCert := filepath.Join("/etc/v2node/certs/nskan.com", "hysteria2151.cer")
		wantKey := filepath.Join("/etc/v2node/certs/nskan.com", "hysteria2151.key")
		if cf != wantCert || kf != wantKey {
			t.Fatalf("mode=%s: got (%q, %q), want (%q, %q)", mode, cf, kf, wantCert, wantKey)
		}
	}

	tlsFile := TlsSettings{
		CertMode: "file",
		CertFile: "/etc/V2bXT/fullchain.cer",
		KeyFile:  "/etc/V2bXT/cert.key",
	}
	cf, kf := resolveCertPaths("/etc/v2node/certs/nskan.com", "trojan", 36, tlsFile)
	if cf != "/etc/V2bXT/fullchain.cer" || kf != "/etc/V2bXT/cert.key" {
		t.Fatalf("mode=file: got (%q, %q), want custom paths", cf, kf)
	}
}

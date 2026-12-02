package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnsureCANameConstraintsAndLifetime(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "ca.pem")

	cert, key, certPEM, created, err := ensureCAAt(caPath)
	if err != nil {
		t.Fatalf("ensureCAAt failed: %v", err)
	}
	if !created {
		t.Fatal("expected created=true for new CA")
	}
	if len(certPEM) == 0 {
		t.Fatal("expected non-empty certPEM")
	}
	if !cert.IsCA || !cert.BasicConstraintsValid {
		t.Fatal("generated cert must be a valid CA")
	}
	if cert.Subject.CommonName != "fuck_baidunetdisk Local CA" {
		t.Fatalf("unexpected CommonName: %q", cert.Subject.CommonName)
	}
	if !cert.PermittedDNSDomainsCritical {
		t.Fatal("PermittedDNSDomainsCritical must be true")
	}
	if len(cert.PermittedDNSDomains) != 1 || cert.PermittedDNSDomains[0] != clientHost {
		t.Fatalf("PermittedDNSDomains = %v, want [%q]", cert.PermittedDNSDomains, clientHost)
	}
	if cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		t.Fatalf("MaxPathLen=%d MaxPathLenZero=%v, want 0/true", cert.MaxPathLen, cert.MaxPathLenZero)
	}

	remaining := time.Until(cert.NotAfter)
	if remaining < 360*24*time.Hour || remaining > 370*24*time.Hour {
		t.Fatalf("CA lifetime out of ~1 year range: %v", remaining)
	}

	// Second call must reuse existing valid CA.
	cert2, _, _, created2, err := ensureCAAt(caPath)
	if err != nil {
		t.Fatalf("second ensureCAAt failed: %v", err)
	}
	if created2 {
		t.Fatal("expected created=false when loading valid existing CA")
	}
	if cert2.SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Fatal("expected same CA serial number on reload")
	}

	// Verify leaf cert against CA for pan.baidu.com (succeeds) and evil.example.com (fails).
	leafTLS, err := makeLeafCert(cert, key)
	if err != nil {
		t.Fatalf("makeLeafCert failed: %v", err)
	}
	leaf, err := x509.ParseCertificate(leafTLS.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	leafRemaining := time.Until(leaf.NotAfter)
	if leafRemaining < 28*24*time.Hour || leafRemaining > 31*24*time.Hour {
		t.Fatalf("leaf lifetime out of ~30 day range: %v", leafRemaining)
	}

	roots := x509.NewCertPool()
	roots.AddCert(cert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName: clientHost,
		Roots:   roots,
	}); err != nil {
		t.Fatalf("leaf verification for %s failed: %v", clientHost, err)
	}

	// Attempting to verify a cert signed by this CA for another domain must fail due to Name Constraints.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9999),
		Subject:      pkix.Name{CommonName: "evil.example.com"},
		DNSNames:     []string{"evil.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	otherDER, err := x509.CreateCertificate(rand.Reader, otherTmpl, cert, &otherKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	otherCert, err := x509.ParseCertificate(otherDER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherCert.Verify(x509.VerifyOptions{
		DNSName: "evil.example.com",
		Roots:   roots,
	}); err == nil {
		t.Fatal("expected Name Constraints to reject evil.example.com")
	}
}

func TestEnsureCARegeneratesLegacyUnconstrainedCA(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "ca.pem")

	legacyKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	legacySerial := big.NewInt(12345)
	legacyTmpl := &x509.Certificate{
		SerialNumber:          legacySerial,
		Subject:               pkix.Name{CommonName: "fuck_baidunetdisk Local CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	legacyDER, err := x509.CreateCertificate(rand.Reader, legacyTmpl, legacyTmpl, &legacyKey.PublicKey, legacyKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, pemEncodeCA(legacyDER, legacyKey), 0o600); err != nil {
		t.Fatal(err)
	}

	cert, _, _, regenerated, err := ensureCAAt(caPath)
	if err != nil {
		t.Fatalf("ensureCAAt failed: %v", err)
	}
	if !regenerated {
		t.Fatal("expected legacy unconstrained CA to be regenerated")
	}
	if cert.SerialNumber.Cmp(legacySerial) == 0 {
		t.Fatal("regenerated CA must have a new serial number")
	}
	if !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) != 1 || cert.PermittedDNSDomains[0] != clientHost {
		t.Fatalf("regenerated CA missing Name Constraints: critical=%v domains=%v", cert.PermittedDNSDomainsCritical, cert.PermittedDNSDomains)
	}
}

func TestEnsureCARegeneratesExpiredOrMismatchedCA(t *testing.T) {
	t.Run("near-expiry", func(t *testing.T) {
		caPath := filepath.Join(t.TempDir(), "ca.pem")
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:                big.NewInt(77),
			Subject:                     pkix.Name{CommonName: "fuck_baidunetdisk Local CA"},
			NotBefore:                   time.Now().Add(-48 * time.Hour),
			NotAfter:                    time.Now().Add(12 * time.Hour), // < 24h remaining
			KeyUsage:                    x509.KeyUsageCertSign,
			BasicConstraintsValid:       true,
			IsCA:                        true,
			MaxPathLenZero:              true,
			PermittedDNSDomainsCritical: true,
			PermittedDNSDomains:         []string{clientHost},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(caPath, pemEncodeCA(der, k), 0o600); err != nil {
			t.Fatal(err)
		}

		cert, _, _, regenerated, err := ensureCAAt(caPath)
		if err != nil {
			t.Fatal(err)
		}
		if !regenerated {
			t.Fatal("expected near-expiry CA to be regenerated")
		}
		if time.Until(cert.NotAfter) < 360*24*time.Hour {
			t.Fatalf("unexpected short NotAfter: %v", cert.NotAfter)
		}
	})

	t.Run("mismatched-key", func(t *testing.T) {
		caPath := filepath.Join(t.TempDir(), "ca.pem")
		certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:                big.NewInt(88),
			Subject:                     pkix.Name{CommonName: "fuck_baidunetdisk Local CA"},
			NotBefore:                   time.Now().Add(-time.Hour),
			NotAfter:                    time.Now().AddDate(1, 0, 0),
			KeyUsage:                    x509.KeyUsageCertSign,
			BasicConstraintsValid:       true,
			IsCA:                        true,
			MaxPathLenZero:              true,
			PermittedDNSDomainsCritical: true,
			PermittedDNSDomains:         []string{clientHost},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &certKey.PublicKey, certKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(caPath, pemEncodeCA(der, wrongKey), 0o600); err != nil {
			t.Fatal(err)
		}

		cert, key, _, regenerated, err := ensureCAAt(caPath)
		if err != nil {
			t.Fatal(err)
		}
		if !regenerated {
			t.Fatal("expected mismatched-key CA to be regenerated")
		}
		if !isValidCA(cert, key) {
			t.Fatal("regenerated CA failed isValidCA")
		}
	})
}

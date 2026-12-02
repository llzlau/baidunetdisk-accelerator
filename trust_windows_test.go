//go:build windows

package main

import (
	"crypto/x509"
	"syscall"
	"testing"
	"unsafe"
)

func TestCertContextLayoutMatchesSyscall(t *testing.T) {
	var local certContext
	var std syscall.CertContext

	if unsafe.Sizeof(local) != unsafe.Sizeof(std) {
		t.Fatalf("certContext size mismatch: got %d, want %d", unsafe.Sizeof(local), unsafe.Sizeof(std))
	}
	if unsafe.Offsetof(local.dwCertEncodingType) != unsafe.Offsetof(std.EncodingType) {
		t.Fatalf("dwCertEncodingType offset mismatch: got %d, want %d", unsafe.Offsetof(local.dwCertEncodingType), unsafe.Offsetof(std.EncodingType))
	}
	if unsafe.Offsetof(local.pbCertEncoded) != unsafe.Offsetof(std.EncodedCert) {
		t.Fatalf("pbCertEncoded offset mismatch: got %d, want %d", unsafe.Offsetof(local.pbCertEncoded), unsafe.Offsetof(std.EncodedCert))
	}
	if unsafe.Offsetof(local.cbCertEncoded) != unsafe.Offsetof(std.Length) {
		t.Fatalf("cbCertEncoded offset mismatch: got %d, want %d", unsafe.Offsetof(local.cbCertEncoded), unsafe.Offsetof(std.Length))
	}
	if unsafe.Offsetof(local.pCertInfo) != unsafe.Offsetof(std.CertInfo) {
		t.Fatalf("pCertInfo offset mismatch: got %d, want %d", unsafe.Offsetof(local.pCertInfo), unsafe.Offsetof(std.CertInfo))
	}
	if unsafe.Offsetof(local.hCertStore) != unsafe.Offsetof(std.Store) {
		t.Fatalf("hCertStore offset mismatch: got %d, want %d", unsafe.Offsetof(local.hCertStore), unsafe.Offsetof(std.Store))
	}
}

func TestEnumUserRootCertParsesDER(t *testing.T) {
	store := openUserRootStore()
	if store == 0 {
		t.Fatal("openUserRootStore returned 0")
	}
	defer procCertCloseStore.Call(store, 0)

	cc, err := syscall.CertEnumCertificatesInStore(syscall.Handle(store), nil)
	if err != nil || cc == nil {
		t.Skip("no certificates in CurrentUser ROOT store")
	}
	defer syscall.CertFreeCertificateContext(cc)

	if cc.EncodedCert == nil || cc.Length <= 1 {
		t.Fatalf("invalid certificate buffer: ptr=%v len=%d", cc.EncodedCert, cc.Length)
	}
	der := unsafe.Slice(cc.EncodedCert, cc.Length)
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Fatalf("x509.ParseCertificate failed on enumerated cert (len=%d): %v", len(der), err)
	}
}

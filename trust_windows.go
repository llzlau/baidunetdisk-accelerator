//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"github.com/llzlau/baidunetdisk-accelerator/internal/opstate"
)

var (
	crypt32                              = syscall.NewLazyDLL("crypt32.dll")
	procCertOpenStore                    = crypt32.NewProc("CertOpenStore")
	procCertAddEncodedCertificateToStore = crypt32.NewProc("CertAddEncodedCertificateToStore")
	procCertCloseStore                   = crypt32.NewProc("CertCloseStore")
	procCertDeleteCertificateFromStore   = crypt32.NewProc("CertDeleteCertificateFromStore")
)

const (
	certStoreProvSystem        = 10
	certSystemStoreCurrentUser = 0x00010000
	certStoreAddReplace        = 3
	certEncodingType           = 0x00000001 | 0x00010001
)

type certContext struct {
	dwCertEncodingType uint32
	pbCertEncoded      *byte
	cbCertEncoded      uint32
	pCertInfo          unsafe.Pointer
	hCertStore         uintptr
}

type windowsTrust struct{}

func newTrustManager() TrustManager { return windowsTrust{} }

func openUserRootStore() uintptr {
	name, err := syscall.UTF16PtrFromString("ROOT")
	if err != nil {
		return 0
	}
	store, _, _ := procCertOpenStore.Call(certStoreProvSystem, 0, 0, certSystemStoreCurrentUser, uintptr(unsafe.Pointer(name)))
	return store
}

func (windowsTrust) Install(ctx TrustContext) ([]opstate.TrustRecord, error) {
	block, _ := pem.Decode(ctx.CAPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("CA 证书 PEM 无效")
	}
	der := block.Bytes
	sum := sha256.Sum256(der)
	fingerprint := hex.EncodeToString(sum[:])

	store := openUserRootStore()
	if store == 0 {
		return nil, errors.New("打开用户证书存储区失败（CertOpenStore）")
	}
	defer procCertCloseStore.Call(store, 0)

	ret, _, callErr := procCertAddEncodedCertificateToStore.Call(
		store,
		certEncodingType,
		uintptr(unsafe.Pointer(&der[0])),
		uintptr(len(der)),
		certStoreAddReplace,
		0,
	)
	if ret == 0 {
		return nil, fmt.Errorf("将证书添加到存储区失败（CertAddEncodedCertificateToStore）：%v", callErr)
	}
	return []opstate.TrustRecord{{
		Kind:        opstate.TrustWindowsUserRoot,
		Fingerprint: fingerprint,
		Installed:   true,
	}}, nil
}

func isTrustedInUserRoot(caPEM []byte) bool {
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return false
	}
	sum := sha256.Sum256(block.Bytes)
	fingerprint := hex.EncodeToString(sum[:])

	store := openUserRootStore()
	if store == 0 {
		return false
	}
	defer procCertCloseStore.Call(store, 0)

	var cc *syscall.CertContext
	for {
		var err error
		cc, err = syscall.CertEnumCertificatesInStore(syscall.Handle(store), cc)
		if err != nil || cc == nil {
			break
		}
		if cc.EncodedCert != nil && cc.Length > 0 {
			der := unsafe.Slice(cc.EncodedCert, cc.Length)
			s := sha256.Sum256(der)
			if hex.EncodeToString(s[:]) == fingerprint {
				_ = syscall.CertFreeCertificateContext(cc)
				return true
			}
		}
	}
	return false
}

func (windowsTrust) Remove(rec *opstate.TrustRecord) error {
	if rec == nil || rec.Fingerprint == "" {
		return nil
	}
	store := openUserRootStore()
	if store == 0 {
		return errors.New("打开用户证书存储区失败（CertOpenStore）")
	}
	defer procCertCloseStore.Call(store, 0)

	var cc *syscall.CertContext
	for {
		var err error
		cc, err = syscall.CertEnumCertificatesInStore(syscall.Handle(store), cc)
		if err != nil || cc == nil {
			break
		}
		if cc.EncodedCert != nil && cc.Length > 0 {
			der := unsafe.Slice(cc.EncodedCert, cc.Length)
			sum := sha256.Sum256(der)
			if hex.EncodeToString(sum[:]) == rec.Fingerprint {
				ret, _, callErr := procCertDeleteCertificateFromStore.Call(uintptr(unsafe.Pointer(cc)))
				if ret == 0 {
					return fmt.Errorf("删除用户 Root 证书失败（CertDeleteCertificateFromStore）：%v", callErr)
				}
				return nil
			}
		}
	}
	return nil
}

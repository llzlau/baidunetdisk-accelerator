//go:build windows

package main

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/llzlau/baidunetdisk-accelerator/internal/filetxn"
	"github.com/llzlau/baidunetdisk-accelerator/internal/opstate"
)

func TestResolveClientManual(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPDATA", filepath.Join(dir, "appdata"))
	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "localappdata"))
	t.Setenv("ProgramFiles", filepath.Join(dir, "pf"))
	t.Setenv("ProgramFiles(x86)", filepath.Join(dir, "pfx86"))
	t.Setenv("ProgramW6432", filepath.Join(dir, "pf64"))

	old := stdinReader
	defer func() { stdinReader = old }()
	stdinReader = bufio.NewReader(strings.NewReader("2\n"))

	target, err := resolveClient()
	if err != nil {
		t.Fatal(err)
	}
	if target.autoLaunch {
		t.Fatal("manual mode should not auto launch")
	}
	if target.ini == "" {
		t.Fatal("ini path is empty")
	}
}

func TestResolveClientInputPath(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "BaiduNetdisk")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(root, "BaiduNetdisk.exe")
	if err := os.WriteFile(exe, []byte("test"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPDATA", filepath.Join(dir, "appdata"))
	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "localappdata"))
	t.Setenv("ProgramFiles", filepath.Join(dir, "pf"))
	t.Setenv("ProgramFiles(x86)", filepath.Join(dir, "pfx86"))
	t.Setenv("ProgramW6432", filepath.Join(dir, "pf64"))

	old := stdinReader
	defer func() { stdinReader = old }()
	stdinReader = bufio.NewReader(strings.NewReader("1\n\"" + root + "\"\n"))

	target, err := resolveClient()
	if err != nil {
		t.Fatal(err)
	}
	if !target.autoLaunch {
		t.Fatal("expected auto launch")
	}
	if !strings.EqualFold(target.exe, exe) {
		t.Fatalf("unexpected exe: %s", target.exe)
	}
}

func TestCleanInputPath(t *testing.T) {
	t.Setenv("APPDATA", `C:\Users\tester\AppData\Roaming`)
	got := cleanInputPath("  \"%APPDATA%\\baidu\\BaiduNetdisk\"  ")
	want := `C:\Users\tester\AppData\Roaming\baidu\BaiduNetdisk`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestExitCodeFor(t *testing.T) {
	if got := ExitCodeFor(nil); got != ExitOK {
		t.Fatalf("nil = %d", got)
	}
	if got := ExitCodeFor(errors.New("boom")); got != ExitFailure {
		t.Fatalf("generic = %d", got)
	}
	if got := ExitCodeFor(&RestoreError{ConfigErr: errors.New("x")}); got != ExitIncomplete {
		t.Fatalf("config = %d", got)
	}
	if got := ExitCodeFor(&RestoreError{RestartErr: errors.New("x")}); got != ExitRestartFailed {
		t.Fatalf("restart = %d", got)
	}
}

func TestHostsBlockRoundTrip(t *testing.T) {
	original := "127.0.0.1 localhost\n10.0.0.1 example\n"
	built, err := buildHostsContent(original)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(built, hostsMarkerBegin) || !strings.Contains(built, hostsMarkerEnd) {
		t.Fatalf("markers missing: %s", built)
	}
	rest, changed, err := stripHostsBlock(built)
	if err != nil || !changed {
		t.Fatalf("strip: changed=%v err=%v", changed, err)
	}
	if !strings.Contains(rest, "127.0.0.1 localhost") || !strings.Contains(rest, "10.0.0.1 example") {
		t.Fatalf("user content lost: %s", rest)
	}
}

func TestHostsDamagedMarkers(t *testing.T) {
	cases := []string{
		hostsMarkerBegin + "\nfoo\n",
		hostsMarkerEnd + "\nfoo\n",
		hostsMarkerEnd + "\nfoo\n" + hostsMarkerBegin + "\n",
		hostsMarkerBegin + "\n" + hostsMarkerBegin + "\n" + hostsMarkerEnd + "\n",
	}
	for _, input := range cases {
		if _, _, err := stripHostsBlock(input); err == nil {
			t.Fatalf("expected error for %q", input)
		}
		if _, err := buildHostsContent(input); err == nil {
			t.Fatalf("expected build error for %q", input)
		}
	}
}

func TestRewriteTarget(t *testing.T) {
	cases := []struct {
		url  string
		want string
	}{
		{"https://pan.baidu.com/rest/2.0/membership/product?method=strategyguideconfig&sid=22", "guide"},
		{"https://pan.baidu.com/rest/2.0/membership/priviledge?method=consume&type=1", "consume"},
		{"https://pan.baidu.com/rest/2.0/membership/product?method=other&sid=22", ""},
		{"https://example.com/rest/2.0/membership/product?method=strategyguideconfig&sid=22", ""},
	}
	for _, c := range cases {
		req, err := http.NewRequest(http.MethodGet, c.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := rewriteTarget(req); got != c.want {
			t.Fatalf("rewriteTarget(%s) = %q, want %q", c.url, got, c.want)
		}
	}
}

func TestLoggingBodyPreservesBytes(t *testing.T) {
	payload := strings.Repeat("error-body-", 1000)
	body := newLoggingBody(io.NopCloser(strings.NewReader(payload)), http.StatusInternalServerError, false)
	got, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatalf("body changed: got %d bytes want %d", len(got), len(payload))
	}
}

func TestWindowsLock(t *testing.T) {
	key := "test-lock-" + t.Name()
	first, err := AcquireLock(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireLock(key); !errors.Is(err, ErrLocked) {
		t.Fatalf("second acquire = %v, want ErrLocked", err)
	}
	if err := first.Release(); err != nil {
		t.Fatal(err)
	}
	third, err := AcquireLock(key)
	if err != nil {
		t.Fatalf("re-acquire after release: %v", err)
	}
	third.Release()
}

func TestRestoreOperationConfig(t *testing.T) {
	dir := t.TempDir()
	ini := filepath.Join(dir, "ProxySetting.ini")
	originalIni := []byte("original-proxy-config")
	if err := os.WriteFile(ini, originalIni, 0o644); err != nil {
		t.Fatal(err)
	}
	iniSnap, err := filetxn.Take(ini)
	if err != nil {
		t.Fatal(err)
	}
	iniBackup := ini + ".speedup-backup"
	if err := iniSnap.WriteBackup(iniBackup); err != nil {
		t.Fatal(err)
	}

	cert := filepath.Join(dir, "cacert.pem")
	originalCert := []byte("user-cert-data\n")
	if err := os.WriteFile(cert, originalCert, 0o644); err != nil {
		t.Fatal(err)
	}
	certSnap, err := filetxn.Take(cert)
	if err != nil {
		t.Fatal(err)
	}
	certBackup := cert + ".speedup-backup"
	if err := certSnap.WriteBackup(certBackup); err != nil {
		t.Fatal(err)
	}
	block := "\r\nCA-BLOCK\r\n"
	if _, err := filetxn.AppendBlock(cert, block); err != nil {
		t.Fatal(err)
	}

	op := &opstate.Operation{
		Platform: "windows",
		Files: []opstate.FileRecord{
			{Path: ini, Existed: true, Mode: uint32(iniSnap.Mode), SHA256: iniSnap.SHA256, Backup: iniBackup, Modified: true},
			{Path: cert, Existed: true, Mode: uint32(certSnap.Mode), SHA256: certSnap.SHA256, Backup: certBackup, Block: block, Modified: true},
		},
	}
	path := filepath.Join(dir, "operation.json")
	store, err := opstate.Begin(path, op)
	if err != nil {
		t.Fatal(err)
	}
	if err := filetxn.AtomicReplace(ini, []byte("proxy-config"), 0o644, -1, -1); err != nil {
		t.Fatal(err)
	}

	if err := restoreOperationConfig(op); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(ini)
	if string(got) != string(originalIni) {
		t.Fatalf("ini not restored: %q", got)
	}
	got, _ = os.ReadFile(cert)
	if string(got) != string(originalCert) {
		t.Fatalf("cert block not removed: %q", got)
	}
	if loaded, err := opstate.Load(path); err != nil || loaded == nil {
		t.Fatalf("journal should be retained until explicitly removed: %v %v", loaded, err)
	}
	store.Remove()
}

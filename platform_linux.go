//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/llzlau/baidunetdisk-accelerator/internal/filetxn"
	"github.com/llzlau/baidunetdisk-accelerator/internal/opstate"
)

type linuxCAStore struct {
	name    string
	dir     string
	path    string
	cmd     string
	cmdArgs []string
}

var linuxCAStores = []linuxCAStore{
	{
		name:    "debian",
		dir:     "/usr/local/share/ca-certificates",
		path:    "/usr/local/share/ca-certificates/fuck_baidunetdisk.crt",
		cmd:     "update-ca-certificates",
		cmdArgs: nil,
	},
	{
		name:    "rhel",
		dir:     "/etc/pki/ca-trust/source/anchors",
		path:    "/etc/pki/ca-trust/source/anchors/fuck_baidunetdisk.crt",
		cmd:     "update-ca-trust",
		cmdArgs: []string{"extract"},
	},
	{
		name:    "arch",
		dir:     "/etc/ca-certificates/trust-source/anchors",
		path:    "/etc/ca-certificates/trust-source/anchors/fuck_baidunetdisk.crt",
		cmd:     "trust",
		cmdArgs: []string{"extract-compat"},
	},
}

func detectLinuxCAStore() (linuxCAStore, error) {
	for _, s := range linuxCAStores {
		if _, err := exec.LookPath(s.cmd); err != nil {
			continue
		}
		if _, err := os.Stat(s.dir); err == nil {
			return s, nil
		}
	}
	for _, s := range linuxCAStores {
		if _, err := exec.LookPath(s.cmd); err == nil {
			return s, nil
		}
	}
	return linuxCAStore{}, fmt.Errorf("未找到受支持的系统 CA 更新工具（update-ca-certificates / update-ca-trust / trust）")
}

func runLinuxCAUpdate(s linuxCAStore) error {
	out, err := exec.Command(s.cmd, s.cmdArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("执行 %s 失败：%v %s", s.cmd, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func linuxCAStoreForPath(path string) (linuxCAStore, bool) {
	for _, s := range linuxCAStores {
		if path == s.path || strings.HasPrefix(path, s.dir+"/") {
			return s, true
		}
	}
	return linuxCAStore{}, false
}

func findClient() (clientInfo, error) {
	root := "/opt/baidunetdisk"
	exe := filepath.Join(root, "baidunetdisk")
	if _, err := os.Stat(exe); err != nil {
		return clientInfo{}, fmt.Errorf("未找到百度网盘客户端：%s", exe)
	}
	return clientInfo{
		Root:      root,
		Exe:       exe,
		Resources: filepath.Join(root, "resources"),
		Name:      "baidunetdisk",
	}, nil
}

type linuxProcess struct{}

func newProcessManager() ProcessManager { return linuxProcess{} }

func lookupUID(userName string) (int, bool) {
	if userName == "" || userName == "root" {
		return 0, userName == "root"
	}
	u, err := user.Lookup(userName)
	if err != nil {
		return -1, false
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return -1, false
	}
	return uid, true
}

func processUID(pid int) (int, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return -1, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.Atoi(fields[1]); err == nil {
					return v, true
				}
			}
		}
	}
	return -1, false
}

func (linuxProcess) FindRunning(userName, exe string) ([]ProcessInfo, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	wantUID, filterUID := lookupUID(userName)
	dir := filepath.Dir(exe)
	var out []ProcessInfo
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil {
			continue
		}
		match := target == exe ||
			(filepath.Dir(target) == dir && filepath.Base(target) == "baidunetdiskhost")
		if !match {
			continue
		}
		if filterUID {
			if uid, ok := processUID(pid); !ok || uid != wantUID {
				continue
			}
		}
		out = append(out, ProcessInfo{PID: pid, Exe: target, User: userName})
	}
	return out, nil
}

func linuxPIDMatchesExe(pid int, exe string) bool {
	if pid <= 0 {
		return false
	}
	target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	target = strings.TrimSuffix(target, " (deleted)")
	if exe == "" {
		base := filepath.Base(target)
		return base == "baidunetdisk" || base == "baidunetdiskhost"
	}
	return target == exe ||
		(filepath.Dir(target) == filepath.Dir(exe) && filepath.Base(target) == "baidunetdiskhost")
}

func (linuxProcess) Stop(procs []ProcessInfo) error {
	for _, p := range procs {
		if !linuxPIDMatchesExe(p.PID, p.Exe) {
			continue
		}
		if err := syscall.Kill(p.PID, syscall.SIGTERM); err != nil {
			continue
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for _, p := range procs {
		for time.Now().Before(deadline) {
			if !linuxPIDMatchesExe(p.PID, p.Exe) {
				break
			}
			if err := syscall.Kill(p.PID, 0); err != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if linuxPIDMatchesExe(p.PID, p.Exe) {
			if err := syscall.Kill(p.PID, 0); err == nil {
				syscall.Kill(p.PID, syscall.SIGKILL)
			}
		}
	}
	return nil
}

func (linuxProcess) Start(exe, dir, userName string) (ProcessInfo, error) {
	var args []string
	if userName == "" || userName == "root" {
		args = []string{"--no-sandbox"}
	}
	var cmd *exec.Cmd
	if userName != "" && userName != "root" {
		cmd = exec.Command("runuser", append([]string{"-u", userName, "--", exe}, args...)...)
		cmd.Env = os.Environ()
		cmd.Dir = dir
		if err := cmd.Start(); err != nil {
			cmd = exec.Command("sudo", append([]string{"-u", userName, "--", exe}, args...)...)
			cmd.Env = os.Environ()
			cmd.Dir = dir
			if err := cmd.Start(); err != nil {
				return ProcessInfo{}, fmt.Errorf("启动客户端失败：%w", err)
			}
		}
	} else {
		cmd = exec.Command(exe, args...)
		cmd.Dir = dir
		if err := cmd.Start(); err != nil {
			return ProcessInfo{}, fmt.Errorf("启动客户端失败：%w", err)
		}
	}
	go cmd.Wait()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		procs, err := linuxProcess{}.FindRunning(userName, exe)
		if err == nil && len(procs) > 0 {
			return procs[0], nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return ProcessInfo{}, fmt.Errorf("客户端进程未启动或启动后立即退出（用户 %q，路径 %s）", userName, exe)
}

func (linuxProcess) Verify(p ProcessInfo) error {
	if err := syscall.Kill(p.PID, 0); err != nil {
		return fmt.Errorf("客户端进程 %d 不存在：%w", p.PID, err)
	}
	return nil
}

type linuxTrust struct{}

func newTrustManager() TrustManager { return linuxTrust{} }

func (linuxTrust) Install(ctx TrustContext) ([]opstate.TrustRecord, error) {
	store, err := detectLinuxCAStore()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(store.dir, 0o755); err != nil {
		return nil, err
	}
	if err := filetxn.AtomicReplace(store.path, ctx.CAPEM, 0o644, -1, -1); err != nil {
		return nil, err
	}
	if err := runLinuxCAUpdate(store); err != nil {
		_ = os.Remove(store.path)
		return nil, fmt.Errorf("更新系统 CA 失败：%w", err)
	}
	records := []opstate.TrustRecord{{
		Kind:      opstate.TrustLinuxSystem,
		Path:      store.path,
		Installed: true,
	}}

	// Best effort NSS trust for Chromium/Electron clients (needs libnss3-tools).
	if u, err := user.Lookup(ctx.User); err == nil {
		nssdb := filepath.Join(u.HomeDir, ".pki", "nssdb")
		if _, statErr := os.Stat(nssdb); statErr == nil {
			if err := exec.Command("certutil", "-d", "sql:"+nssdb, "-A", "-t", "C,,", "-n", "fuck_baidunetdisk Local CA", "-i", store.path).Run(); err == nil {
				records = append(records, opstate.TrustRecord{
					Kind:      opstate.TrustNSS,
					DB:        nssdb,
					Nickname:  "fuck_baidunetdisk Local CA",
					Installed: true,
				})
			}
		}
	}
	return records, nil
}

func (linuxTrust) Remove(rec *opstate.TrustRecord) error {
	if rec == nil {
		return nil
	}
	switch rec.Kind {
	case opstate.TrustLinuxSystem:
		if rec.Path != "" {
			_, statErr := os.Stat(rec.Path)
			existed := statErr == nil
			if err := os.Remove(rec.Path); err != nil && !os.IsNotExist(err) {
				return err
			}
			if !existed {
				return nil
			}
			if store, ok := linuxCAStoreForPath(rec.Path); ok {
				if _, lpErr := exec.LookPath(store.cmd); lpErr == nil {
					if err := runLinuxCAUpdate(store); err != nil {
						return fmt.Errorf("更新系统 CA 失败：%w", err)
					}
					return nil
				}
			}
			store, err := detectLinuxCAStore()
			if err != nil {
				return err
			}
			if err := runLinuxCAUpdate(store); err != nil {
				return fmt.Errorf("更新系统 CA 失败：%w", err)
			}
			return nil
		}

		var firstErr error
		for _, store := range linuxCAStores {
			_, statErr := os.Stat(store.path)
			if statErr != nil {
				continue
			}
			if err := os.Remove(store.path); err != nil && !os.IsNotExist(err) {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if _, lpErr := exec.LookPath(store.cmd); lpErr == nil {
				if err := runLinuxCAUpdate(store); err != nil && firstErr == nil {
					firstErr = fmt.Errorf("更新系统 CA 失败：%w", err)
				}
			}
		}
		return firstErr
	case opstate.TrustNSS:
		if rec.DB == "" || rec.Nickname == "" {
			return nil
		}
		if _, err := os.Stat(rec.DB); os.IsNotExist(err) {
			return nil
		}
		out, err := exec.Command("certutil", "-d", "sql:"+rec.DB, "-D", "-n", rec.Nickname).CombinedOutput()
		if err != nil {
			return fmt.Errorf("从 NSS 数据库删除 CA 失败：%v %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	return nil
}

func flushDNS() {
	exec.Command("resolvectl", "flush-caches").Run()
	exec.Command("systemd-resolve", "--flush-caches").Run()
}

func removeDefaultTrust(tm TrustManager, _ []byte, userName string) error {
	if err := tm.Remove(&opstate.TrustRecord{Kind: opstate.TrustLinuxSystem}); err != nil {
		return err
	}
	if u, err := user.Lookup(userName); err == nil {
		nssdb := filepath.Join(u.HomeDir, ".pki", "nssdb")
		if _, statErr := os.Stat(nssdb); statErr == nil {
			_ = tm.Remove(&opstate.TrustRecord{
				Kind:     opstate.TrustNSS,
				DB:       nssdb,
				Nickname: "fuck_baidunetdisk Local CA",
			})
		}
	}
	return nil
}

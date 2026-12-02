# Changelog

All notable changes to `baidunetdisk-accelerator` are documented in this file.

## [v2.0.0-refactor] - Hardened Derivative of `Futureppo/fuck_baidunetdisk` (`c59c0f0`)

Baseline upstream: [Futureppo/fuck_baidunetdisk](https://github.com/Futureppo/fuck_baidunetdisk) @ `c59c0f0` (PolyForm Noncommercial License 1.0.0).

### Security Hardening
- **X.509 Name Constraints & Short-Lived Certificates (`common.go`)**:
  - Restricted generated local CA certificates with `PermittedDNSDomainsCritical: true`, `PermittedDNSDomains: []string{"pan.baidu.com"}`, `MaxPathLen: 0`, and `MaxPathLenZero: true`.
  - Shortened CA lifetime to 1 year and leaf certificate lifetime to 30 days.
  - Added startup validation in `ensureCAAt` to verify expiration (>24h remaining), Name Constraints, and public/private key match; automatically regenerates legacy unconstrained or invalid CA files.
- **SSRF / Open-Proxy / Self-Loop Protection (`proxy_core.go`)**:
  - Added `validateTunnelTarget` using `net.SplitHostPort` (with IPv6 support) to block loopback (`127.0.0.0/8`, `::1`, `localhost`), unspecified (`0.0.0.0`, `::`), link-local / metadata (`169.254.0.0/16`, `fe80::/10`), self-port loops, and non-web ports (restricted to `80`, `443`, `8080`, `8443`).
- **Automatic Credential Redaction & Bounded Error Logging (`proxy_core.go`)**:
  - Added `redactURI` and `redactText` to mask sensitive parameters (`bdstoken`, `bduss`, `stoken`, `access_token`, `token`, `sign`, `cookie`, `cuid`, `devuid`, `rand`, `uk`, `pan_token`, `passwd`, `password`) by default.
  - Added `-debug-raw-log` opt-in CLI flag for unredacted protocol diagnostics.
  - Bounded `loggingBody` capture to `4096` bytes to prevent OOM on large upstream error responses while streaming full unmodified bytes to the client.
- **PID-Reuse TOCTOU Protection (`platform_windows.go`, `platform_darwin.go`, `platform_linux.go`)**:
  - Verified target process identity before termination across all platforms (Windows process image validation, macOS `ps` check, Linux `/proc/<pid>/exe` check).
- **Electron Sandbox Preservation on Linux (`platform_linux.go`)**:
  - Only passes `--no-sandbox` when running as `root` (or empty user), preserving Electron sandbox isolation for normal users.
- **Cryptographic DNS TXID (`dns_unix.go`)**:
  - Replaced predictable DNS transaction IDs with `crypto/rand`.

### Architecture & Reliability Improvements
- **Unified Proxy Engine (`proxy_core.go`, `console.go`)**:
  - Consolidated Windows and Unix HTTP rewrite pipelines into `proxyEngine` and shared interactive console loop (`runConsoleLoop` with `defer signal.Stop`).
  - Replaced `strings.NewReader(string(body))` with zero-copy `bytes.NewReader(body)`.
  - Implemented RFC 7230 compliant hop-by-hop header stripping in `copyHeaders` (including dynamic tokens declared in `Connection`).
  - Fixed `rewriteGuide` Chinese copy typo (`你有10个极速下载券待使用`) and switched `object_starttime` / `object_endtime` to dynamic timestamps.
  - Added error handling for `crypto/rand.Read` in `consumeBody`.
- **Shared MITM HTTP/2 Server (`server.go`, `main.go`)**:
  - Introduced `chanListener` to feed intercepted MITM TLS connections into a single shared HTTP/2 `http.Server` instead of spawning per-connection servers.
  - Added rate-limited saturation logging to `LimitListener.Accept()`.
- **WebSocket Upgrade Lifecycle Fix (`proxy_core.go`)**:
  - Fixed file descriptor leaks (`defer conn.Close()`, non-101 response body close), preserved buffered client bytes via `io.MultiReader(br, conn)`, and added `CloseWrite()` half-close + `sync.WaitGroup` synchronization to eliminate goroutine leaks.
- **Windows Platform Fixes (`platform_windows.go`, `lock_windows.go`, `internal/filetxn`)**:
  - Fixed Windows handle leaks, single-instance mutex locking edge cases, and atomic file rename retries under transient file locks.
- **Unix DNS & Linux Multi-Distro CA Support (`dns_unix.go`, `platform_linux.go`)**:
  - Upgraded Unix DNS resolver to honor dynamic upstream record TTLs.
  - Added automatic CA store detection and management for Debian/Ubuntu (`update-ca-certificates`), RHEL/Fedora/CentOS (`update-ca-trust extract`), and Arch Linux (`trust extract-compat`).

### Module, CI & Testing
- Re-homed Go module path to `github.com/llzlau/baidunetdisk-accelerator`.
- Updated GitHub Actions release workflow artifacts to `baidunetdisk-accelerator-*` and enabled `go vet ./...` + `go test -race ./...` in CI.
- Added comprehensive unit test suites covering CA Name Constraints/regeneration, URI/text redaction, bounded `loggingBody`, `validateTunnelTarget`, `rewriteGuide`/`consumeBody`, and `chanListener` concurrency.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRedactURI(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "no query",
			in:   "/rest/2.0/membership/product",
			want: "/rest/2.0/membership/product",
		},
		{
			name: "no sensitive params",
			in:   "/rest/2.0/membership/product?method=strategyguideconfig&sid=22",
			want: "/rest/2.0/membership/product?method=strategyguideconfig&sid=22",
		},
		{
			name: "multiple sensitive params and case insensitivity",
			in:   "/api?method=consume&BDUSS=secret1&bdstoken=tok2&Access_Token=at3&sign=sig4&stoken=st5&uk=99999&type=1#frag",
			want: "/api?method=consume&BDUSS=[REDACTED]&bdstoken=[REDACTED]&Access_Token=[REDACTED]&sign=[REDACTED]&stoken=[REDACTED]&uk=[REDACTED]&type=1#frag",
		},
		{
			name: "percent encoded key",
			in:   "/api?%62%64%75%73%73=hidden&ok=1",
			want: "/api?%62%64%75%73%73=[REDACTED]&ok=1",
		},
		{
			name: "password and cuid and devuid",
			in:   "/login?passwd=p1&password=p2&cuid=c1&devuid=d1&pan_token=pt1&rand=r1",
			want: "/login?passwd=[REDACTED]&password=[REDACTED]&cuid=[REDACTED]&devuid=[REDACTED]&pan_token=[REDACTED]&rand=[REDACTED]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := redactURI(tc.in); got != tc.want {
				t.Fatalf("redactURI(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRedactText(t *testing.T) {
	in := `{"bduss":"secret-bduss","bdstoken":"tok123","access_token":"at456","sign":"deadbeef","uk":12345678,"safe":"visible"}`
	got := redactText(in)
	for _, secret := range []string{"secret-bduss", "tok123", "at456", "deadbeef", "12345678"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q leaked in redacted text: %s", secret, got)
		}
	}
	if !strings.Contains(got, `"safe":"visible"`) {
		t.Fatalf("safe field altered: %s", got)
	}

	kv := "BDUSS=abc123; STOKEN=xyz789; method=consume"
	gotKV := redactText(kv)
	if strings.Contains(gotKV, "abc123") || strings.Contains(gotKV, "xyz789") {
		t.Fatalf("KV secrets leaked: %s", gotKV)
	}
	if !strings.Contains(gotKV, "method=consume") {
		t.Fatalf("non-sensitive KV altered: %s", gotKV)
	}

	hdr := "Cookie: BDUSS=supersecret; other=1\r\nX-Safe: ok"
	gotHdr := redactText(hdr)
	if strings.Contains(gotHdr, "supersecret") {
		t.Fatalf("header secret leaked: %s", gotHdr)
	}
	if !strings.Contains(gotHdr, "X-Safe: ok") {
		t.Fatalf("safe header altered: %s", gotHdr)
	}
}

func TestLoggingBodyBoundedAndStreamsFullPayload(t *testing.T) {
	prefix := `{"bduss":"topsecret","msg":"`
	filler := strings.Repeat("A", maxLogBodyBytes*3)
	suffix := `"}`
	payload := prefix + filler + suffix

	rc := newLoggingBody(io.NopCloser(strings.NewReader(payload)), http.StatusInternalServerError, false)
	lb, ok := rc.(*loggingBody)
	if !ok {
		t.Fatalf("expected *loggingBody, got %T", rc)
	}

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("streamed bytes mismatch: got %d, want %d", len(got), len(payload))
	}
	if lb.buf.Len() != maxLogBodyBytes {
		t.Fatalf("captured log buffer len = %d, want %d", lb.buf.Len(), maxLogBodyBytes)
	}
	if !lb.truncated {
		t.Fatal("expected truncated=true for payload > maxLogBodyBytes")
	}
}

func TestValidateTunnelTarget(t *testing.T) {
	allowed := []struct {
		target   string
		selfPort int
		wantHost string
		wantPort string
	}{
		{"pan.baidu.com:443", 18080, "pan.baidu.com", "443"},
		{"pan.baidu.com", 18080, "pan.baidu.com", "443"},
		{"pan.baidu.com:80", 18080, "pan.baidu.com", "80"},
		{"pan.baidu.com:8080", 18080, "pan.baidu.com", "8080"},
		{"pan.baidu.com:8443", 18080, "pan.baidu.com", "8443"},
		{"[2400:da00::6666]:443", 18080, "2400:da00::6666", "443"},
		{"[2400:da00::6666]", 18080, "2400:da00::6666", "443"},
		{"2400:da00::6666", 18080, "2400:da00::6666", "443"},
	}
	for _, tc := range allowed {
		h, p, err := validateTunnelTarget(tc.target, tc.selfPort)
		if err != nil {
			t.Errorf("validateTunnelTarget(%q) unexpected error: %v", tc.target, err)
			continue
		}
		if h != tc.wantHost || p != tc.wantPort {
			t.Errorf("validateTunnelTarget(%q) = (%q, %q), want (%q, %q)", tc.target, h, p, tc.wantHost, tc.wantPort)
		}
	}

	blocked := []struct {
		name     string
		target   string
		selfPort int
	}{
		{"empty", "", 18080},
		{"loopback ipv4", "127.0.0.1:443", 18080},
		{"loopback ipv4 range", "127.0.0.2:443", 18080},
		{"self-port loop", "127.0.0.1:18080", 18080},
		{"loopback ipv6", "[::1]:443", 18080},
		{"loopback ipv6 bare", "::1", 18080},
		{"localhost", "localhost:443", 18080},
		{"sub localhost", "foo.localhost:443", 18080},
		{"localhost trailing dot", "localhost.:443", 18080},
		{"unspecified ipv4", "0.0.0.0:443", 18080},
		{"unspecified ipv6", "[::]:443", 18080},
		{"aws metadata link-local", "169.254.169.254:80", 18080},
		{"link-local https", "169.254.169.254:443", 18080},
		{"ipv6 link-local", "[fe80::1]:443", 18080},
		{"ipv6 link-local zone", "[fe80::1%eth0]:443", 18080},
		{"ssh port", "pan.baidu.com:22", 18080},
		{"mysql port", "pan.baidu.com:3306", 18080},
		{"redis port", "pan.baidu.com:6379", 18080},
		{"invalid port", "pan.baidu.com:99999", 18080},
		{"non-numeric port", "pan.baidu.com:https", 18080},
	}
	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			if h, p, err := validateTunnelTarget(tc.target, tc.selfPort); err == nil {
				t.Fatalf("expected error for %q, got allowed (%q, %q)", tc.target, h, p)
			}
		})
	}
}

func TestCopyHeadersRFC7230(t *testing.T) {
	src := http.Header{
		"Connection":          {"keep-alive, X-Custom-Hop, X-Second-Hop"},
		"Keep-Alive":          {"timeout=5"},
		"Proxy-Authorization": {"Basic abc"},
		"Proxy-Connection":    {"keep-alive"},
		"Transfer-Encoding":   {"chunked"},
		"Upgrade":             {"websocket"},
		"X-Custom-Hop":        {"drop-me"},
		"X-Second-Hop":        {"drop-me-too"},
		"Content-Type":        {"application/json"},
		"X-Preserve":          {"v1", "v2"},
	}
	dst := make(http.Header)
	copyHeaders(dst, src)

	for _, stripped := range []string{
		"Connection", "Keep-Alive", "Proxy-Authorization", "Proxy-Connection",
		"Transfer-Encoding", "Upgrade", "X-Custom-Hop", "X-Second-Hop",
	} {
		if dst.Get(stripped) != "" {
			t.Errorf("hop-by-hop header %q was not stripped: %q", stripped, dst.Get(stripped))
		}
	}
	if got := dst.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	vals := dst.Values("X-Preserve")
	if len(vals) != 2 || vals[0] != "v1" || vals[1] != "v2" {
		t.Errorf("X-Preserve = %v, want [v1 v2]", vals)
	}
}

func TestRewriteGuideAndConsumeBody(t *testing.T) {
	before := time.Now().Unix()
	out := rewriteGuide([]byte(`{"error_code":0,"config":{}}`))
	after := time.Now().Unix()

	var root map[string]any
	if err := json.Unmarshal(out, &root); err != nil {
		t.Fatalf("unmarshal rewriteGuide output: %v", err)
	}
	cfg := root["config"].(map[string]any)
	pi := cfg["priviledge_info"].(map[string]any)
	if int(pi["priviledge_num"].(float64)) != 10 {
		t.Fatalf("priviledge_num = %v, want 10", pi["priviledge_num"])
	}
	pl := pi["priviledge_list"].(map[string]any)
	items := pl["not_consume_priviledge_list"].([]any)
	item := items[0].(map[string]any)

	startTime := int64(item["object_starttime"].(float64))
	endTime := int64(item["object_endtime"].(float64))
	if startTime < before-3605 || startTime > after-3595 {
		t.Fatalf("object_starttime = %d out of expected [now-3600] range", startTime)
	}
	if endTime < before+365*86400-5 || endTime > after+365*86400+5 {
		t.Fatalf("object_endtime = %d out of expected [now+365d] range", endTime)
	}

	tray := cfg["tray_sub_tip"].(map[string]any)
	subTip := tray["priviledge_sub_tip"].(map[string]any)
	if got := subTip["content"].(string); got != "你有10个极速下载券待使用" {
		t.Fatalf("subTip.content = %q, want %q", got, "你有10个极速下载券待使用")
	}

	// Non-zero error_code should pass through untouched.
	errPayload := `{"error_code":31045,"error_msg":"not login"}`
	if got := string(rewriteGuide([]byte(errPayload))); got != errPayload {
		t.Fatalf("non-zero error_code modified: %s", got)
	}

	// consumeBody checks.
	cOut := consumeBody(300)
	var cObj map[string]any
	if err := json.Unmarshal(cOut, &cObj); err != nil {
		t.Fatalf("unmarshal consumeBody: %v", err)
	}
	if int(cObj["error_code"].(float64)) != 0 {
		t.Fatalf("consumeBody error_code = %v, want 0", cObj["error_code"])
	}
	sr := cObj["speed_ret"].(map[string]any)
	if int64(sr["duration"].(float64)) != 300 {
		t.Fatalf("consumeBody duration = %v, want 300", sr["duration"])
	}
	tok := sr["token"].(string)
	if len(tok) != 64 {
		t.Fatalf("consumeBody token len = %d, want 64", len(tok))
	}
}

func TestChanListenerLifecycle(t *testing.T) {
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
	ln := newChanListener(addr, 4)
	if ln.Addr() != addr {
		t.Fatalf("Addr() = %v, want %v", ln.Addr(), addr)
	}
	if ln.Enqueue(nil) {
		t.Fatal("Enqueue(nil) must return false")
	}

	const total = 16
	accepted := make(chan net.Conn, total)
	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	var enqueueWG sync.WaitGroup
	for i := 0; i < total; i++ {
		enqueueWG.Add(1)
		go func() {
			defer enqueueWG.Done()
			c1, c2 := net.Pipe()
			defer c2.Close()
			for !ln.Enqueue(c1) {
				time.Sleep(time.Millisecond)
			}
		}()
	}
	enqueueWG.Wait()

	for i := 0; i < total; i++ {
		select {
		case c := <-accepted:
			c.Close()
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for accepted conn %d/%d", i, total)
		}
	}

	// Enqueue one extra conn and close without accepting — Close must close queued conns.
	queuedA, queuedB := net.Pipe()
	defer queuedB.Close()
	if !ln.Enqueue(queuedA) {
		t.Fatal("expected Enqueue to succeed before Close")
	}

	if err := ln.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	// Idempotent second Close.
	if err := ln.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	acceptWG.Wait()

	// Enqueue after Close must return false.
	afterA, afterB := net.Pipe()
	defer afterA.Close()
	defer afterB.Close()
	if ln.Enqueue(afterA) {
		t.Fatal("Enqueue after Close must return false")
	}

	// Accept after Close must return net.ErrClosed.
	if _, err := ln.Accept(); err != net.ErrClosed {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
}

func TestHandleUpgradePreservesBufferedBytes(t *testing.T) {
	clientSide, proxySide := net.Pipe()
	upProxySide, upServerSide := net.Pipe()

	eng := &proxyEngine{
		logf: func(string, ...any) {},
		dialUpgrade: func(ctx context.Context) (net.Conn, error) {
			return upProxySide, nil
		},
	}

	// Simulate an upstream WebSocket server that responds 101 and echoes client bytes.
	upDone := make(chan string, 1)
	go func() {
		defer upServerSide.Close()
		upBR := bufio.NewReader(upServerSide)
		req, err := http.ReadRequest(upBR)
		if err != nil {
			upDone <- "read-req-err:" + err.Error()
			return
		}
		_ = req.Body.Close()
		_, _ = io.WriteString(upServerSide, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		buf := make([]byte, 12)
		if _, err := io.ReadFull(upBR, buf); err != nil {
			upDone <- "read-ws-err:" + err.Error()
			return
		}
		_, _ = upServerSide.Write([]byte("pong:" + string(buf)))
		upDone <- string(buf)
	}()

	// Pre-buffer "hello-ws-buf" in br alongside the proxySide connection.
	preBuffered := bufio.NewReader(strings.NewReader("hello-ws-buf"))
	if _, err := preBuffered.Peek(12); err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest(http.MethodGet, "https://pan.baidu.com/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")

	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.handleUpgrade(proxySide, preBuffered, req)
	}()

	clientBR := bufio.NewReader(clientSide)
	resp, err := http.ReadResponse(clientBR, req)
	if err != nil {
		t.Fatalf("client ReadResponse failed: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}

	reply := make([]byte, len("pong:hello-ws-buf"))
	if _, err := io.ReadFull(clientBR, reply); err != nil {
		t.Fatalf("client read reply failed: %v", err)
	}
	if string(reply) != "pong:hello-ws-buf" {
		t.Fatalf("reply = %q, want %q", string(reply), "pong:hello-ws-buf")
	}
	clientSide.Close()

	select {
	case gotUp := <-upDone:
		if gotUp != "hello-ws-buf" {
			t.Fatalf("upstream received %q, want %q", gotUp, "hello-ws-buf")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for upstream")
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handleUpgrade did not exit cleanly")
	}
}

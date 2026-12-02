package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxRewriteBody  = 8 << 20
	maxLogBodyBytes = 4096
	guideFakeID     = "9000000001"
)

var hopByHopHeaders = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
	"proxy-connection":    {},
}

var sensitiveKeys = map[string]struct{}{
	"bdstoken":     {},
	"bduss":        {},
	"stoken":       {},
	"access_token": {},
	"token":        {},
	"sign":         {},
	"cookie":       {},
	"cuid":         {},
	"devuid":       {},
	"rand":         {},
	"uk":           {},
	"pan_token":    {},
	"passwd":       {},
	"password":     {},
}

var (
	reRedactJSONStr    = regexp.MustCompile(`(?i)("(?:bdstoken|bduss|stoken|access_token|token|sign|cookie|cuid|devuid|rand|uk|pan_token|passwd|password)"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"`)
	reRedactJSONNum    = regexp.MustCompile(`(?i)("(?:bdstoken|bduss|stoken|access_token|token|sign|cookie|cuid|devuid|rand|uk|pan_token|passwd|password)"\s*:\s*)(-?\d+(?:\.\d+)?)`)
	reRedactKV         = regexp.MustCompile(`(?i)(\b(?:bdstoken|bduss|stoken|access_token|token|sign|cookie|cuid|devuid|rand|uk|pan_token|passwd|password)\s*=\s*)([^\s&;,"'}\]]+)`)
	reRedactHeaderLine = regexp.MustCompile(`(?i)(\b(?:cookie|bduss|stoken|bdstoken|access_token|pan_token|passwd|password)\s*:\s*)([^\r\n]+)`)
)

type proxyEngine struct {
	duration    *atomic.Int64
	transport   *http.Transport
	debugRawLog bool
	logf        func(string, ...any)
	dialUpgrade func(ctx context.Context) (net.Conn, error)
}

func (e *proxyEngine) log(format string, args ...any) {
	if e != nil && e.logf != nil {
		e.logf(format, args...)
		return
	}
	logLine(format, args...)
}

func (e *proxyEngine) doRequest(req *http.Request, forceHTTPSClientHost bool) (*http.Response, error) {
	target := rewriteTarget(req)
	out := req.Clone(req.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Connection")
	if forceHTTPSClientHost {
		out.URL.Scheme = "https"
		out.URL.Host = clientHost
		out.Host = clientHost
	}
	if target != "" {
		out.Header.Del("Accept-Encoding")
	}

	isClient := strings.EqualFold(out.URL.Hostname(), clientHost) || strings.EqualFold(hostOnly(out.Host), clientHost)
	logURI := out.URL.RequestURI()
	if !e.debugRawLog {
		logURI = redactURI(logURI)
	}
	if isClient {
		e.log("请求 %s %s%s", out.Method, out.URL.Hostname(), logURI)
	}

	resp, err := e.transport.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	if isClient {
		e.log("响应 %s %s -> %d", out.Method, logURI, resp.StatusCode)
	}
	if resp.StatusCode >= 400 && isClient {
		resp.Body = newLoggingBody(resp.Body, resp.StatusCode, e.debugRawLog)
	}
	if target == "" {
		return resp, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRewriteBody+1))
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(body) > maxRewriteBody {
		return nil, errors.New("响应体过大，无法重写")
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !resp.Uncompressed && !strings.EqualFold(ce, "identity") {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		e.log("跳过重写：意外的内容编码 %q", ce)
		return resp, nil
	}

	switch target {
	case "guide":
		body = rewriteGuide(body)
		e.log("已重写提速引导响应")
	case "consume":
		dur := int64(defaultSeconds)
		if e.duration != nil {
			dur = e.duration.Load()
		}
		body = consumeBody(dur)
		resp.StatusCode = http.StatusOK
		resp.Status = "200 OK"
		e.log("已重写消费响应，提速时长 %d 秒", dur)
	}

	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-MD5")
	resp.Header.Set("Content-Type", "application/json; charset=UTF-8")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.ContentLength = int64(len(body))
	resp.TransferEncoding = nil
	resp.Uncompressed = false
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

func (e *proxyEngine) handleUpgrade(conn net.Conn, br *bufio.Reader, req *http.Request) {
	defer conn.Close()
	if e.dialUpgrade == nil {
		e.log("协议升级失败：未配置上游拨号器")
		writeProxyError(conn, http.StatusBadGateway, errors.New("未配置上游拨号器"))
		return
	}
	upstream, err := e.dialUpgrade(req.Context())
	if err != nil {
		e.log("协议升级连接失败：%v", err)
		writeProxyError(conn, http.StatusBadGateway, err)
		return
	}
	defer upstream.Close()

	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = ""
	outReq.URL.Host = ""
	if outReq.Host == "" {
		outReq.Host = clientHost
	}
	if err := outReq.Write(upstream); err != nil {
		e.log("协议升级请求写入失败：%v", err)
		return
	}

	upBR := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(upBR, outReq)
	if err != nil {
		e.log("协议升级响应读取失败：%v", err)
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		_ = resp.Write(conn)
		return
	}

	if _, err := fmt.Fprintf(conn, "%s %s\r\n", resp.Proto, resp.Status); err != nil {
		return
	}
	if err := resp.Header.Write(conn); err != nil {
		return
	}
	if _, err := io.WriteString(conn, "\r\n"); err != nil {
		return
	}

	var clientReader io.Reader = conn
	if br != nil && br.Buffered() > 0 {
		clientReader = io.MultiReader(br, conn)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientReader)
		closeWrite(upstream)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(conn, upBR)
		closeWrite(conn)
	}()
	wg.Wait()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// copyHeaders copies headers from src to dst while stripping RFC 7230
// hop-by-hop headers as well as any dynamic header names listed in Connection.
func copyHeaders(dst, src http.Header) {
	var dynamicHop map[string]struct{}
	for _, connVal := range src.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok != "" {
				if dynamicHop == nil {
					dynamicHop = make(map[string]struct{})
				}
				dynamicHop[tok] = struct{}{}
			}
		}
	}
	for key, values := range src {
		lk := strings.ToLower(key)
		if _, ok := hopByHopHeaders[lk]; ok {
			continue
		}
		if _, ok := dynamicHop[lk]; ok {
			continue
		}
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func isSensitiveKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	if _, ok := sensitiveKeys[lk]; ok {
		return true
	}
	if unescaped, err := url.QueryUnescape(lk); err == nil && unescaped != lk {
		_, ok := sensitiveKeys[strings.ToLower(strings.TrimSpace(unescaped))]
		return ok
	}
	return false
}

// redactURI masks sensitive query parameter values in rawURI while preserving
// parameter order and path structure.
func redactURI(rawURI string) string {
	pathPart, rest, hasQuery := strings.Cut(rawURI, "?")
	if !hasQuery {
		return rawURI
	}
	queryPart, fragPart, hasFrag := strings.Cut(rest, "#")
	if queryPart == "" {
		return rawURI
	}
	pairs := strings.Split(queryPart, "&")
	changed := false
	for i, pair := range pairs {
		k, _, hasEq := strings.Cut(pair, "=")
		if hasEq && isSensitiveKey(k) {
			pairs[i] = k + "=[REDACTED]"
			changed = true
		}
	}
	if !changed {
		return rawURI
	}
	out := pathPart + "?" + strings.Join(pairs, "&")
	if hasFrag {
		out += "#" + fragPart
	}
	return out
}

// redactText masks sensitive fields in free-form JSON, query, cookie, or
// header-like text payloads.
func redactText(s string) string {
	if s == "" {
		return s
	}
	s = reRedactJSONStr.ReplaceAllString(s, `${1}"[REDACTED]"`)
	s = reRedactJSONNum.ReplaceAllString(s, `${1}"[REDACTED]"`)
	s = reRedactKV.ReplaceAllString(s, `${1}[REDACTED]`)
	s = reRedactHeaderLine.ReplaceAllString(s, `${1}[REDACTED]`)
	return s
}

// validateTunnelTarget validates a CONNECT target host:port against SSRF,
// loopback/link-local/unspecified targets, self-proxy loops, and disallowed ports.
func validateTunnelTarget(target string, selfPort int) (host, port string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", errors.New("隧道目标为空")
	}

	h, p, splitErr := net.SplitHostPort(target)
	if splitErr != nil {
		switch {
		case strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]"):
			h = target[1 : len(target)-1]
			p = "443"
		case net.ParseIP(target) != nil:
			h = target
			p = "443"
		case !strings.Contains(target, ":"):
			h = target
			p = "443"
		default:
			return "", "", fmt.Errorf("非法隧道目标 %q：%w", target, splitErr)
		}
	}

	h = strings.TrimSpace(h)
	p = strings.TrimSpace(p)
	if h == "" {
		return "", "", errors.New("隧道目标主机为空")
	}
	portNum, err := strconv.Atoi(p)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return "", "", fmt.Errorf("非法隧道端口 %q", p)
	}

	lowerHost := strings.TrimSuffix(strings.ToLower(h), ".")
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		return "", "", fmt.Errorf("禁止通过隧道访问本地主机 %q", h)
	}

	ipHost := h
	if idx := strings.IndexByte(ipHost, '%'); idx >= 0 {
		ipHost = ipHost[:idx]
	}
	if ip := net.ParseIP(ipHost); ip != nil {
		if ip.IsLoopback() {
			if selfPort > 0 && portNum == selfPort {
				return "", "", fmt.Errorf("禁止通过隧道回连代理自身端口 %d", selfPort)
			}
			return "", "", fmt.Errorf("禁止通过隧道访问回环地址 %q", h)
		}
		if ip.IsUnspecified() {
			return "", "", fmt.Errorf("禁止通过隧道访问未指定地址 %q", h)
		}
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return "", "", fmt.Errorf("禁止通过隧道访问链路本地地址 %q", h)
		}
	}

	switch p {
	case "80", "443", "8080", "8443":
	default:
		return "", "", fmt.Errorf("禁止通过隧道访问端口 %s", p)
	}

	return h, p, nil
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func rewriteTarget(req *http.Request) string {
	host := req.URL.Hostname()
	if host == "" {
		host = hostOnly(req.Host)
	}
	if !strings.EqualFold(host, clientHost) {
		return ""
	}
	q := req.URL.Query()
	switch req.URL.Path {
	case "/rest/2.0/membership/product":
		if q.Get("method") == "strategyguideconfig" && q.Get("sid") == "22" {
			return "guide"
		}
	case "/rest/2.0/membership/priviledge":
		if q.Get("method") == "consume" && q.Get("type") == "1" {
			return "consume"
		}
	}
	return ""
}

func rewriteGuide(body []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return body
	}
	if ec, ok := root["error_code"].(json.Number); ok && ec.String() != "0" {
		return body
	}
	cfg, ok := root["config"].(map[string]any)
	if !ok {
		cfg = map[string]any{}
		root["config"] = cfg
	}
	pi, ok := cfg["priviledge_info"].(map[string]any)
	if !ok {
		pi = map[string]any{}
		cfg["priviledge_info"] = pi
	}
	pl, ok := pi["priviledge_list"].(map[string]any)
	if !ok {
		pl = map[string]any{}
		pi["priviledge_list"] = pl
	}
	now := time.Now().Unix()
	startTime := now - 3600
	endTime := now + 365*86400
	endDate := time.Unix(endTime, 0).Format("2006-01-02 15:04")

	pl["not_consume_priviledge_list"] = []any{map[string]any{
		"id":               guideFakeID,
		"object_id":        guideFakeID,
		"object_type":      1,
		"object_name":      "极速下载券",
		"object_endtime":   endTime,
		"object_starttime": startTime,
		"status":           0,
		"count":            10,
	}}
	pi["priviledge_num"] = 10
	tray, ok := cfg["tray_sub_tip"].(map[string]any)
	if !ok {
		tray = map[string]any{}
		cfg["tray_sub_tip"] = tray
	}
	tray["priviledge_sub_tip"] = map[string]any{
		"content":     "你有10个极速下载券待使用",
		"content_ext": fmt.Sprintf("你有10个<em>极速下载券</em>待使用（<em>%s之前有效</em>）", endDate),
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return body
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func consumeBody(duration int64) []byte {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		sum := sha256.Sum256([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
		copy(token, sum[:])
	}
	obj := map[string]any{
		"error_code": 0,
		"error_msg":  "",
		"request_id": 0,
		"sub_code":   0,
		"speed_ret": map[string]any{
			"timestamp": time.Now().Unix(),
			"duration":  duration,
			"token":     hex.EncodeToString(token),
		},
	}
	data, _ := json.Marshal(obj)
	return data
}

func writeProxyError(conn net.Conn, status int, err error) {
	if err == nil {
		err = errors.New("未知错误")
	}
	body := fmt.Sprintf("代理错误：%v", err)
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}

// loggingBody streams a response body to the client unchanged while recording
// up to maxLogBodyBytes for diagnostics. It never alters Content-Length or bytes.
type loggingBody struct {
	rc        io.ReadCloser
	buf       bytes.Buffer
	status    int
	raw       bool
	truncated bool
	once      sync.Once
}

func newLoggingBody(rc io.ReadCloser, status int, raw bool) io.ReadCloser {
	return &loggingBody{rc: rc, status: status, raw: raw}
}

func (b *loggingBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 {
		rem := maxLogBodyBytes - b.buf.Len()
		if rem > 0 {
			if n <= rem {
				b.buf.Write(p[:n])
			} else {
				b.buf.Write(p[:rem])
				b.truncated = true
			}
		} else {
			b.truncated = true
		}
	}
	if err == io.EOF {
		b.flush()
	}
	return n, err
}

func (b *loggingBody) Close() error {
	b.flush()
	return b.rc.Close()
}

func (b *loggingBody) flush() {
	b.once.Do(func() {
		text := b.buf.String()
		if !b.raw {
			text = redactText(text)
		}
		if b.truncated {
			text += "...(truncated)"
		}
		logLine("错误响应 %d：%s", b.status, text)
	})
}

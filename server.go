package main

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxConcurrentConns = 256
	readHeaderTimeout  = 15 * time.Second
	handshakeTimeout   = 15 * time.Second
	idleTimeout        = 90 * time.Second
	maxHeaderBytes     = 1 << 20
	dropLogInterval    = 10 * time.Second
)

// ConnTracker keeps the set of live connections so shutdown can close them.
type ConnTracker struct {
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

func NewConnTracker() *ConnTracker {
	return &ConnTracker{conns: make(map[net.Conn]struct{})}
}

func (t *ConnTracker) Add(c net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.conns[c] = struct{}{}
	return true
}

func (t *ConnTracker) Remove(c net.Conn) {
	t.mu.Lock()
	delete(t.conns, c)
	t.mu.Unlock()
}

func (t *ConnTracker) CloseAll() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	conns := make([]net.Conn, 0, len(t.conns))
	for c := range t.conns {
		conns = append(conns, c)
	}
	t.conns = make(map[net.Conn]struct{})
	t.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// LimitPool shares one connection budget and tracker across all listeners.
type LimitPool struct {
	tracker     *ConnTracker
	sem         chan struct{}
	lastDropLog atomic.Int64
}

func NewLimitPool(max int) *LimitPool {
	if max <= 0 {
		max = maxConcurrentConns
	}
	return &LimitPool{tracker: NewConnTracker(), sem: make(chan struct{}, max)}
}

func (p *LimitPool) Wrap(ln net.Listener) net.Listener {
	return &LimitListener{Listener: ln, pool: p}
}

func (p *LimitPool) CloseAll() { p.tracker.CloseAll() }

// LimitListener bounds accepted connections and tracks them for shutdown.
type LimitListener struct {
	net.Listener
	pool *LimitPool
}

func (l *LimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.pool.sem <- struct{}{}:
		default:
			c.Close()
			now := time.Now().UnixNano()
			prev := l.pool.lastDropLog.Load()
			if now-prev >= int64(dropLogInterval) && l.pool.lastDropLog.CompareAndSwap(prev, now) {
				logLine("并发连接数已达上限（%d），已拒绝新连接", cap(l.pool.sem))
			}
			continue
		}
		lc := &limitConn{Conn: c, listener: l}
		if !l.pool.tracker.Add(lc) {
			<-l.pool.sem
			c.Close()
			return nil, net.ErrClosed
		}
		return lc, nil
	}
}

func (l *LimitListener) release(c net.Conn) {
	<-l.pool.sem
	l.pool.tracker.Remove(c)
}

type limitConn struct {
	net.Conn
	listener *LimitListener
	once     sync.Once
}

func (c *limitConn) Close() error {
	c.once.Do(func() { c.listener.release(c) })
	return c.Conn.Close()
}

func (c *limitConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// chanListener feeds pre-accepted connections (such as post-CONNECT MITM TLS
// connections) into a single shared http.Server without spawning a server per
// connection.
type chanListener struct {
	addr   net.Addr
	ch     chan net.Conn
	done   chan struct{}
	mu     sync.RWMutex
	closed bool
}

func newChanListener(addr net.Addr, bufSize int) *chanListener {
	if bufSize <= 0 {
		bufSize = maxConcurrentConns
	}
	return &chanListener{
		addr: addr,
		ch:   make(chan net.Conn, bufSize),
		done: make(chan struct{}),
	}
}

func (l *chanListener) Enqueue(c net.Conn) bool {
	if c == nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return false
	}
	select {
	case l.ch <- c:
		return true
	default:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.done)
	l.mu.Unlock()

	for {
		select {
		case c := <-l.ch:
			_ = c.Close()
		default:
			return nil
		}
	}
}

func (l *chanListener) Addr() net.Addr { return l.addr }

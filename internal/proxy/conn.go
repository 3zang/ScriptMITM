package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/scriptmitm/scriptmitm/internal/certchain"
	"github.com/scriptmitm/scriptmitm/internal/dataplane"
)

type connMeta struct {
	Scheme           string
	ClientIP         string
	OrigDst          *net.TCPAddr
	SNI              string
	OriginCerts      int
	OriginCommonName string
	OriginDNSNames   []string
}

type proxyMetaCarrier interface {
	proxyMeta() *connMeta
}

type metaConn struct {
	net.Conn
	meta *connMeta
}

func (c *metaConn) proxyMeta() *connMeta { return c.meta }

type prefixedConn struct {
	net.Conn
	reader io.Reader
	meta   *connMeta
}

func (c *prefixedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *prefixedConn) proxyMeta() *connMeta       { return c.meta }

type connMetaKey struct{}

func metaFromContext(ctx context.Context) *connMeta {
	meta, _ := ctx.Value(connMetaKey{}).(*connMeta)
	return meta
}

func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return strings.Trim(host, "[]")
}

const (
	maxClientHelloBytes     = 64 * 1024
	tlsRecordHandshakeLimit = 18432
	extServerName           = 0x0000
	extEncryptedClientHello = 0xfe0d
)

type helloInfo struct {
	IsTLS      bool
	ServerName string
	HasECH     bool
}

// readClientHello reads TLS records until the ClientHello handshake message is
// complete. consumed always contains every byte read from conn so the caller
// can replay it to tls.Server or to a passthrough upstream, including on
// malformed and non-TLS connections.
func readClientHello(conn net.Conn, limit int) (consumed []byte, info helloInfo, err error) {
	if limit <= 0 || limit > maxClientHelloBytes {
		limit = maxClientHelloBytes
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetReadDeadline(time.Time{})

	var handshake []byte
	helloLen := 0
	for {
		header := make([]byte, 5)
		n, readErr := io.ReadFull(conn, header)
		if n > 0 {
			consumed = append(consumed, header[:n]...)
		}
		if readErr != nil {
			return consumed, info, readErr
		}
		if header[0] != 0x16 || header[1] != 0x03 || header[2] > 0x04 {
			return consumed, helloInfo{}, nil
		}
		recordLen := int(binary.BigEndian.Uint16(header[3:5]))
		if recordLen <= 0 || recordLen > tlsRecordHandshakeLimit {
			return consumed, helloInfo{IsTLS: true}, fmt.Errorf("invalid TLS record length %d", recordLen)
		}
		if len(consumed)+recordLen > limit {
			return consumed, helloInfo{IsTLS: true}, errors.New("ClientHello exceeds size limit")
		}
		payload := make([]byte, recordLen)
		n, readErr = io.ReadFull(conn, payload)
		if n > 0 {
			consumed = append(consumed, payload[:n]...)
		}
		if readErr != nil {
			return consumed, helloInfo{IsTLS: true}, readErr
		}
		handshake = append(handshake, payload...)
		if len(handshake) < 4 {
			continue
		}
		if handshake[0] != 1 {
			return consumed, helloInfo{IsTLS: true}, fmt.Errorf("expected ClientHello, got handshake type %d", handshake[0])
		}
		helloLen = int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if helloLen <= 0 || helloLen > maxClientHelloBytes {
			return consumed, helloInfo{IsTLS: true}, fmt.Errorf("invalid ClientHello length %d", helloLen)
		}
		if len(handshake) < 4+helloLen {
			continue
		}
		info, err = parseClientHello(handshake[4 : 4+helloLen])
		info.IsTLS = true
		return consumed, info, err
	}
}

func parseClientHello(body []byte) (helloInfo, error) {
	var info helloInfo
	if len(body) < 35 {
		return info, errors.New("ClientHello is too short")
	}
	pos := 34 // legacy_version (2) + random (32)
	sessionLen := int(body[pos])
	pos++
	if pos+sessionLen+2 > len(body) {
		return info, errors.New("ClientHello truncated in session id")
	}
	pos += sessionLen
	cipherLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if cipherLen == 0 || cipherLen%2 != 0 || pos+cipherLen+1 > len(body) {
		return info, errors.New("invalid cipher suites in ClientHello")
	}
	pos += cipherLen
	compLen := int(body[pos])
	pos++
	if compLen == 0 || pos+compLen > len(body) {
		return info, errors.New("invalid compression methods in ClientHello")
	}
	pos += compLen
	if pos == len(body) {
		return info, nil
	}
	if pos+2 > len(body) {
		return info, errors.New("ClientHello truncated in extensions length")
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(body) {
		return info, errors.New("ClientHello extensions are truncated")
	}
	for pos < end {
		if pos+4 > end {
			return info, errors.New("ClientHello extension header is truncated")
		}
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extSize := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extSize > end {
			return info, errors.New("ClientHello extension is truncated")
		}
		data := body[pos : pos+extSize]
		pos += extSize
		switch extType {
		case extServerName:
			if len(data) < 2 {
				return info, errors.New("truncated server_name extension")
			}
			listLen := int(binary.BigEndian.Uint16(data[:2]))
			if listLen != len(data)-2 {
				return info, errors.New("invalid server_name list length")
			}
			cursor := 2
			for cursor < len(data) {
				if cursor+3 > len(data) {
					return info, errors.New("truncated server_name entry")
				}
				nameType := data[cursor]
				nameLen := int(binary.BigEndian.Uint16(data[cursor+1 : cursor+3]))
				cursor += 3
				if cursor+nameLen > len(data) {
					return info, errors.New("truncated server_name entry")
				}
				if nameType == 0 && info.ServerName == "" {
					info.ServerName = string(data[cursor : cursor+nameLen])
				}
				cursor += nameLen
			}
		case extEncryptedClientHello:
			info.HasECH = true
		}
	}
	return info, nil
}

func normalizeSNI(raw string) string {
	host := strings.ToLower(strings.TrimSpace(raw))
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return ""
	}
	if strings.HasPrefix(host, ".") || strings.Contains(host, "..") || net.ParseIP(host) != nil {
		return ""
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return ""
		}
	}
	return host
}

func domainAllowed(host string, patterns []string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	for _, pattern := range patterns {
		if hostMatchesPattern(host, pattern) {
			return true
		}
	}
	return false
}

func hostMatchesPattern(host, pattern string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	if pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") || strings.HasPrefix(pattern, ".") {
		base := strings.TrimPrefix(strings.TrimPrefix(pattern, "*"), ".")
		return base != "" && len(host) > len(base)+1 && strings.HasSuffix(host, "."+base)
	}
	return host == pattern || strings.HasSuffix(host, "."+pattern)
}

func connectionMetaForHTTP(ctx context.Context, conn net.Conn, listenPort int, containerIP string) context.Context {
	if conn == nil {
		return ctx
	}
	if tlsConn, ok := conn.(interface{ NetConn() net.Conn }); ok {
		conn = tlsConn.NetConn()
	}
	if carrier, ok := conn.(proxyMetaCarrier); ok {
		if meta := carrier.proxyMeta(); meta != nil {
			return context.WithValue(ctx, connMetaKey{}, meta)
		}
	}
	meta := &connMeta{Scheme: "http", ClientIP: remoteIP(conn.RemoteAddr())}
	if dst, err := dataplane.OriginalDestination(conn); err == nil && !isDirectListenAddr(dst, listenPort, containerIP) {
		meta.OrigDst = dst
	}
	return context.WithValue(ctx, connMetaKey{}, meta)
}

func isDirectListenAddr(dst *net.TCPAddr, listenPort int, containerIP string) bool {
	if dst == nil {
		return false
	}
	if dst.Port == listenPort {
		return true
	}
	if containerIP != "" && dst.IP != nil && dst.IP.Equal(net.ParseIP(containerIP)) && dst.Port == listenPort {
		return true
	}
	return false
}

type passthroughEntry struct {
	at          time.Time
	originCerts int
	info        certchain.OriginInfo
}

type passthroughCache struct {
	mu    sync.Mutex
	ttl   time.Duration
	items map[string]passthroughEntry
}

func newPassthroughCache(ttl time.Duration) *passthroughCache {
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	return &passthroughCache{ttl: ttl, items: make(map[string]passthroughEntry)}
}

func (c *passthroughCache) key(clientIP, host string) string {
	return strings.ToLower(strings.TrimSpace(clientIP)) + "|" + strings.ToLower(strings.TrimSpace(host))
}

func (c *passthroughCache) Add(clientIP, host string, originCerts int, info certchain.OriginInfo) {
	if c == nil || host == "" {
		return
	}
	info.DNSNames = append([]string(nil), info.DNSNames...)
	c.mu.Lock()
	c.items[c.key(clientIP, host)] = passthroughEntry{
		at:          time.Now(),
		originCerts: originCerts,
		info:        info,
	}
	c.mu.Unlock()
}

func (c *passthroughCache) Get(clientIP, host string) (int, certchain.OriginInfo, bool) {
	if c == nil || host == "" {
		return 0, certchain.OriginInfo{}, false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	key := c.key(clientIP, host)
	entry, ok := c.items[key]
	if !ok {
		return 0, certchain.OriginInfo{}, false
	}
	if now.Sub(entry.at) > c.ttl {
		delete(c.items, key)
		return 0, certchain.OriginInfo{}, false
	}
	info := entry.info
	info.DNSNames = append([]string(nil), entry.info.DNSNames...)
	return entry.originCerts, info, true
}

func (c *passthroughCache) Has(clientIP, host string) bool {
	_, _, ok := c.Get(clientIP, host)
	return ok
}

type rejectionCache struct {
	mu    sync.Mutex
	ttl   time.Duration
	items map[string]time.Time
}

func newRejectionCache(ttl time.Duration) *rejectionCache {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &rejectionCache{ttl: ttl, items: make(map[string]time.Time)}
}

func (c *rejectionCache) key(clientIP, host string) string {
	return strings.ToLower(strings.TrimSpace(clientIP)) + "|" + strings.ToLower(strings.TrimSpace(host))
}

func (c *rejectionCache) Add(clientIP, host string) {
	if c == nil || host == "" {
		return
	}
	now := time.Now()
	c.mu.Lock()
	if len(c.items) >= 1024 {
		for key, expires := range c.items {
			if now.After(expires) {
				delete(c.items, key)
			}
		}
		if len(c.items) >= 1024 {
			c.items = make(map[string]time.Time)
		}
	}
	c.items[c.key(clientIP, host)] = now.Add(c.ttl)
	c.mu.Unlock()
}

func (c *rejectionCache) Has(clientIP, host string) bool {
	if c == nil || host == "" {
		return false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	key := c.key(clientIP, host)
	expires, ok := c.items[key]
	if !ok {
		return false
	}
	if now.After(expires) {
		delete(c.items, key)
		return false
	}
	return true
}

func relayBidirectional(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if closeWriter, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = closeWriter.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyHalf(b, a)
	go copyHalf(a, b)
	<-done
	_ = a.Close()
	_ = b.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

type mitmListener struct {
	raw      net.Listener
	proxy    *Proxy
	acceptCh chan net.Conn
	closeCh  chan struct{}
	once     sync.Once
	wg       sync.WaitGroup
}

func newMITMListener(raw net.Listener, p *Proxy) *mitmListener {
	l := &mitmListener{
		raw: raw, proxy: p,
		acceptCh: make(chan net.Conn, 64),
		closeCh:  make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *mitmListener) acceptLoop() {
	for {
		conn, err := l.raw.Accept()
		if err != nil {
			l.Close()
			return
		}
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			prepared, ok := l.proxy.prepareTLSConn(conn)
			if !ok || prepared == nil {
				return
			}
			select {
			case l.acceptCh <- prepared:
			case <-l.closeCh:
				_ = prepared.Close()
			}
		}()
	}
}

func (l *mitmListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.acceptCh:
		return conn, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *mitmListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.closeCh)
		err = l.raw.Close()
	})
	return err
}

func (l *mitmListener) Addr() net.Addr { return l.raw.Addr() }

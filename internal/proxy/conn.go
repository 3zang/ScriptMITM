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

func readClientHello(conn net.Conn, limit int) ([]byte, string, error) {
	if limit <= 0 {
		limit = 64 * 1024
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetReadDeadline(time.Time{})

	var all []byte
	var handshake []byte
	helloLen := 0
	for {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return nil, "", err
		}
		if header[0] != 0x16 {
			return nil, "", fmt.Errorf("expected TLS handshake record, got type 0x%02x", header[0])
		}
		recordLen := int(binary.BigEndian.Uint16(header[3:5]))
		if recordLen <= 0 || recordLen > 18432 {
			return nil, "", fmt.Errorf("invalid TLS record length %d", recordLen)
		}
		if len(all)+5+recordLen > limit {
			return nil, "", errors.New("ClientHello exceeds size limit")
		}
		payload := make([]byte, recordLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil, "", err
		}
		all = append(all, header...)
		all = append(all, payload...)
		handshake = append(handshake, payload...)
		if len(handshake) >= 4 {
			if handshake[0] != 1 {
				return nil, "", fmt.Errorf("expected ClientHello, got handshake type %d", handshake[0])
			}
			helloLen = int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if helloLen < 38 || helloLen > 64*1024 {
				return nil, "", fmt.Errorf("invalid ClientHello length %d", helloLen)
			}
			if len(handshake) >= 4+helloLen {
				break
			}
		}
	}
	sni, err := parseServerName(handshake[4 : 4+helloLen])
	if err != nil {
		return nil, "", err
	}
	return all, sni, nil
}

func parseServerName(hello []byte) (string, error) {
	if len(hello) < 38 {
		return "", errors.New("ClientHello is too short")
	}
	pos := 4 + 2 + 32
	if pos >= len(hello) {
		return "", errors.New("ClientHello missing session id")
	}
	sessionLen := int(hello[pos])
	pos += 1 + sessionLen
	if pos+2 > len(hello) {
		return "", errors.New("ClientHello missing cipher suites")
	}
	cipherLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2 + cipherLen
	if pos >= len(hello) {
		return "", errors.New("ClientHello missing compression methods")
	}
	compLen := int(hello[pos])
	pos += 1 + compLen
	if pos+2 > len(hello) {
		return "", nil
	}
	extLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(hello) {
		return "", errors.New("ClientHello extensions are truncated")
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(hello[pos : pos+2])
		extSize := int(binary.BigEndian.Uint16(hello[pos+2 : pos+4]))
		pos += 4
		if pos+extSize > end {
			return "", errors.New("ClientHello extension is truncated")
		}
		if extType == 0 {
			data := hello[pos : pos+extSize]
			if len(data) < 2 {
				return "", nil
			}
			listLen := int(binary.BigEndian.Uint16(data[:2]))
			if listLen+2 > len(data) {
				return "", nil
			}
			cursor := 2
			for cursor+3 <= 2+listLen {
				nameType := data[cursor]
				nameLen := int(binary.BigEndian.Uint16(data[cursor+1 : cursor+3]))
				cursor += 3
				if cursor+nameLen > len(data) {
					return "", nil
				}
				if nameType == 0 {
					return strings.TrimSuffix(strings.ToLower(string(data[cursor:cursor+nameLen])), "."), nil
				}
				cursor += nameLen
			}
			return "", nil
		}
		pos += extSize
	}
	return "", nil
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

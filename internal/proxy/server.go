package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/scriptmitm/scriptmitm/internal/certchain"
	"github.com/scriptmitm/scriptmitm/internal/config"
	"github.com/scriptmitm/scriptmitm/internal/dataplane"
	"github.com/scriptmitm/scriptmitm/internal/flow"
	"github.com/scriptmitm/scriptmitm/internal/rules"
)

type Proxy struct {
	cfg         config.Config
	certs       *certchain.Provider
	store       *flow.Store
	hub         *flow.Hub
	engine      *rules.Engine
	transport   *http.Transport
	clients     []*net.IPNet
	passthrough *passthroughCache
	rejected    *rejectionCache
	started     time.Time

	mu          sync.Mutex
	httpServer  *http.Server
	httpsServer *http.Server
	httpLn      net.Listener
	httpsLn     *mitmListener
}

func New(cfg config.Config, certs *certchain.Provider, store *flow.Store, hub *flow.Hub, engine *rules.Engine) (*Proxy, error) {
	clients := make([]*net.IPNet, 0, len(cfg.InterceptClients))
	for _, value := range cfg.InterceptClients {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			if ip := net.ParseIP(value); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				network = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
			} else {
				return nil, fmt.Errorf("parse intercept client %q: %w", value, err)
			}
		}
		clients = append(clients, network)
	}
	return &Proxy{
		cfg: cfg, certs: certs, store: store, hub: hub, engine: engine,
		transport:   newUpstreamTransport(),
		clients:     clients,
		passthrough: newPassthroughCache(cfg.PassthroughTTL),
		rejected:    newRejectionCache(5 * time.Minute),
		started:     time.Now(),
	}, nil
}

func (p *Proxy) Run(ctx context.Context) error {
	httpLn, err := net.Listen("tcp", p.cfg.HTTPListen)
	if err != nil {
		return fmt.Errorf("listen HTTP %s: %w", p.cfg.HTTPListen, err)
	}
	httpsRaw, err := net.Listen("tcp", p.cfg.HTTPSListen)
	if err != nil {
		httpLn.Close()
		return fmt.Errorf("listen HTTPS %s: %w", p.cfg.HTTPSListen, err)
	}
	p.mu.Lock()
	p.httpLn = httpLn
	p.httpsLn = newMITMListener(httpsRaw, p)
	p.httpServer = &http.Server{
		Handler:           http.HandlerFunc(p.handle),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return connectionMetaForHTTP(ctx, conn, p.cfg.HTTPPort(), p.cfg.ContainerIP)
		},
	}
	p.httpsServer = &http.Server{
		Handler:           http.HandlerFunc(p.handle),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return connectionMetaForHTTP(ctx, conn, p.cfg.HTTPSPort(), p.cfg.ContainerIP)
		},
	}
	httpServer := p.httpServer
	httpsServer := p.httpsServer
	mitmLn := p.httpsLn
	p.mu.Unlock()

	errCh := make(chan error, 2)
	go func() {
		err := httpServer.Serve(httpLn)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errCh <- fmt.Errorf("HTTP proxy: %w", err)
		}
	}()
	go func() {
		err := httpsServer.Serve(mitmLn)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errCh <- fmt.Errorf("HTTPS proxy: %w", err)
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	_ = httpsServer.Shutdown(shutdownCtx)
	_ = httpLn.Close()
	_ = mitmLn.Close()
	p.transport.CloseIdleConnections()
	return runErr
}

func (p *Proxy) Shutdown(ctx context.Context) error {
	p.mu.Lock()
	httpServer, httpsServer, httpLn, mitmLn := p.httpServer, p.httpsServer, p.httpLn, p.httpsLn
	p.mu.Unlock()
	var first error
	if httpServer != nil {
		if err := httpServer.Shutdown(ctx); err != nil && first == nil {
			first = err
		}
	}
	if httpsServer != nil {
		if err := httpsServer.Shutdown(ctx); err != nil && first == nil {
			first = err
		}
	}
	if httpLn != nil {
		_ = httpLn.Close()
	}
	if mitmLn != nil {
		_ = mitmLn.Close()
	}
	p.transport.CloseIdleConnections()
	return first
}

func (p *Proxy) allowedClient(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, network := range p.clients {
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

func (p *Proxy) prepareTLSConn(raw net.Conn) (net.Conn, bool) {
	clientIP := remoteIP(raw.RemoteAddr())
	if !p.allowedClient(clientIP) {
		_ = raw.Close()
		return nil, false
	}
	origDst, err := dataplane.OriginalDestination(raw)
	if err != nil || isDirectListenAddr(origDst, p.cfg.HTTPSPort(), p.cfg.ContainerIP) {
		origDst = nil
	}
	port := 443
	if origDst != nil && origDst.Port > 0 {
		port = origDst.Port
	}
	start := time.Now()
	rawHello, hello, readErr := readClientHello(raw, maxClientHelloBytes)
	if readErr != nil {
		reason := "ClientHello parse failed: " + readErr.Error() + "; passthrough"
		p.recordPassthroughFlow(clientIP, "", origDst, port, 0, certchain.OriginInfo{}, reason, start)
		p.relayPassthrough(raw, rawHello, "", origDst, port)
		return nil, false
	}
	if !hello.IsTLS {
		p.recordPassthroughFlow(clientIP, "", origDst, port, 0, certchain.OriginInfo{}, "non-TLS traffic on HTTPS port; passthrough", start)
		p.relayPassthrough(raw, rawHello, "", origDst, port)
		return nil, false
	}
	host := normalizeSNI(hello.ServerName)
	if hello.HasECH {
		p.recordPassthroughFlow(clientIP, host, origDst, port, 0, certchain.OriginInfo{}, "ECH enabled; passthrough", start)
		p.relayPassthrough(raw, rawHello, host, origDst, port)
		return nil, false
	}
	if host == "" {
		reason := "no usable domain SNI; passthrough"
		if strings.TrimSpace(hello.ServerName) != "" {
			reason = "SNI is not a usable domain; passthrough"
		}
		p.recordPassthroughFlow(clientIP, "", origDst, port, 0, certchain.OriginInfo{}, reason, start)
		p.relayPassthrough(raw, rawHello, "", origDst, port)
		return nil, false
	}
	if domainAllowed(host, p.cfg.MITMBypassDomains) {
		p.recordPassthroughFlow(clientIP, host, origDst, port, 0, certchain.OriginInfo{}, "bypass host list; passthrough", start)
		p.relayPassthrough(raw, rawHello, host, origDst, port)
		return nil, false
	}
	if p.cfg.PassthroughOnFailure {
		if p.rejected != nil && p.rejected.Has(clientIP, host) {
			p.recordPassthroughFlow(clientIP, host, origDst, port, 0, certchain.OriginInfo{}, "cached passthrough after client rejected MITM certificate", start)
			p.relayPassthrough(raw, rawHello, host, origDst, port)
			return nil, false
		}
		if p.passthrough != nil {
			if originCount, originInfo, ok := p.passthrough.Get(clientIP, host); ok {
				p.recordPassthroughFlow(clientIP, host, origDst, port, originCount, originInfo, "cached passthrough after previous MITM failure", start)
				p.relayPassthrough(raw, rawHello, host, origDst, port)
				return nil, false
			}
		}
	}

	fetchCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	cert, originCount, originInfo, fetchErr := p.certs.CertificateForHost(fetchCtx, host, port)
	cancel()
	if fetchErr != nil {
		if p.cfg.PassthroughOnFailure && p.passthrough != nil {
			p.passthrough.Add(clientIP, host, originCount, originInfo)
		}
		p.recordPassthroughFlow(clientIP, host, origDst, port, originCount, originInfo, "MITM certificate chain fetch failed: "+fetchErr.Error(), start)
		p.relayPassthrough(raw, rawHello, host, origDst, port)
		return nil, false
	}

	prefixed := &prefixedConn{Conn: raw, reader: io.MultiReader(bytes.NewReader(rawHello), raw)}
	tlsConn := tls.Server(prefixed, &tls.Config{
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	handshakeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	handshakeErr := tlsConn.HandshakeContext(handshakeCtx)
	cancel()
	if handshakeErr != nil {
		if p.cfg.PassthroughOnFailure && p.rejected != nil {
			p.rejected.Add(clientIP, host)
		}
		p.recordTLSHandshakeFailure(clientIP, host, port, originCount, originInfo, handshakeErr, start)
		_ = tlsConn.Close()
		return nil, false
	}
	prefixed.meta = &connMeta{
		Scheme: "https", ClientIP: clientIP, OrigDst: origDst,
		SNI: host, OriginCerts: originCount,
		OriginCommonName: originInfo.CommonName,
		OriginDNSNames:   append([]string(nil), originInfo.DNSNames...),
	}
	return tlsConn, true
}

func (p *Proxy) relayPassthrough(raw net.Conn, rawHello []byte, host string, origDst *net.TCPAddr, port int) {
	defer raw.Close()
	dialAddr := ""
	if origDst != nil && origDst.IP != nil {
		dialAddr = origDst.String()
	} else if host != "" && port > 0 {
		dialAddr = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if dialAddr == "" {
		return
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	upstream, err := dialer.Dial("tcp", dialAddr)
	if err != nil {
		log.Printf("passthrough dial %s for %s failed: %v", dialAddr, remoteIP(raw.RemoteAddr()), err)
		return
	}
	defer upstream.Close()
	if len(rawHello) > 0 {
		if _, err := upstream.Write(rawHello); err != nil {
			log.Printf("passthrough replay to %s failed: %v", dialAddr, err)
			return
		}
	}
	relayBidirectional(raw, upstream)
}

func (p *Proxy) recordPassthroughFlow(clientIP, host string, origDst *net.TCPAddr, port, originCerts int, originInfo certchain.OriginInfo, reason string, start time.Time) {
	displayHost := host
	if displayHost == "" && origDst != nil && origDst.IP != nil {
		displayHost = origDst.IP.String()
	}
	urlValue := ""
	if displayHost != "" {
		urlHost := displayHost
		if port > 0 && port != 443 {
			urlHost = net.JoinHostPort(displayHost, strconv.Itoa(port))
		}
		urlValue = "https://" + urlHost + "/"
	}
	f := &flow.Flow{
		ID: newFlowID(), Timestamp: start.UTC(), ClientIP: clientIP, Scheme: "https",
		Protocol: "tls", Method: "TLS", Host: displayHost, Port: port, Path: "/",
		URL: urlValue, Passthrough: true, Intercepted: false,
		TLS: flow.TLSInfo{
			ServerName:       host,
			OriginCerts:      originCerts,
			OriginCommonName: originInfo.CommonName,
			OriginDNSNames:   append([]string(nil), originInfo.DNSNames...),
		},
		Error: reason,
	}
	p.saveFlow(f, true)
}

func (p *Proxy) recordTLSHandshakeFailure(clientIP, host string, port, originCerts int, originInfo certchain.OriginInfo, err error, start time.Time) {
	f := &flow.Flow{
		ID: newFlowID(), Timestamp: start.UTC(), ClientIP: clientIP, Scheme: "https",
		Protocol: "tls", Method: "TLS", Host: host, Port: port, Path: "/",
		URL: "https://" + host + "/", Intercepted: true,
		TLS: flow.TLSInfo{
			ServerName:       host,
			OriginCerts:      originCerts,
			OriginCommonName: originInfo.CommonName,
			OriginDNSNames:   append([]string(nil), originInfo.DNSNames...),
		},
		Error: "TLS MITM handshake failed: " + err.Error(),
	}
	p.saveFlow(f, true)
}

func (p *Proxy) saveFlow(f *flow.Flow, broadcast bool) {
	if f == nil {
		return
	}
	stored := f.Clone()
	if p.cfg.RedactSensitiveHeaders {
		stored.RequestHeaders = flow.RedactHeaders(stored.RequestHeaders, p.cfg.SensitiveHeaders)
		stored.ResponseHeaders = flow.RedactHeaders(stored.ResponseHeaders, p.cfg.SensitiveHeaders)
	}
	if err := p.store.Save(stored); err != nil {
		log.Printf("save flow %s: %v", stored.ID, err)
	}
	if broadcast {
		p.hub.Broadcast("flow", stored.Summary())
	}
}

func (p *Proxy) handle(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	meta := metaFromContext(r.Context())
	if meta == nil {
		meta = &connMeta{Scheme: "http", ClientIP: remoteIPAddr(r.RemoteAddr)}
	}
	scheme := meta.Scheme
	if r.TLS != nil {
		scheme = "https"
	}
	if scheme == "" {
		scheme = "http"
	}
	clientIP := meta.ClientIP
	if clientIP == "" {
		clientIP = remoteIPAddr(r.RemoteAddr)
	}
	if !p.allowedClient(clientIP) {
		http.Error(w, "client is not allowed", http.StatusForbidden)
		return
	}
	hostHeader := strings.TrimSpace(r.Host)
	hostname := certchain.NormalizeHost(hostHeader)
	if scheme == "https" && meta.SNI != "" {
		hostname = certchain.NormalizeHost(meta.SNI)
	}
	if hostname == "" {
		http.Error(w, "missing Host/SNI", http.StatusBadRequest)
		return
	}
	defaultPort := 80
	if scheme == "https" {
		defaultPort = 443
	}
	upstreamIP := ""
	upstreamPort := defaultPort
	if meta.OrigDst != nil {
		upstreamIP = meta.OrigDst.IP.String()
		if meta.OrigDst.Port > 0 {
			upstreamPort = meta.OrigDst.Port
		}
	}
	if upstreamIP == "" || upstreamPort == p.cfg.HTTPPort() || upstreamPort == p.cfg.HTTPSPort() {
		upstreamIP = hostname
		upstreamPort = defaultPort
	}
	if hostHeader == "" {
		hostHeader = hostname
		if upstreamPort != defaultPort {
			hostHeader = net.JoinHostPort(hostname, strconv.Itoa(upstreamPort))
		}
	}
	dialAddr := net.JoinHostPort(upstreamIP, strconv.Itoa(upstreamPort))
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	query := r.URL.RawQuery
	requestURI := r.URL.EscapedPath()
	if requestURI == "" {
		requestURI = path
	}
	if query != "" {
		requestURI += "?" + query
	}
	fullURL := scheme + "://" + hostHeader + requestURI
	if r.URL.IsAbs() {
		fullURL = r.URL.String()
	}

	reqHeaders := cloneHTTPHeader(r.Header)
	if reqHeaders == nil {
		reqHeaders = make(http.Header)
	}
	if reqHeaders.Get("Host") == "" && hostHeader != "" {
		reqHeaders.Set("Host", hostHeader)
	}
	f := &flow.Flow{
		ID: newFlowID(), Timestamp: start.UTC(), ClientIP: clientIP,
		ClientPort: remotePortAddr(r.RemoteAddr), Scheme: scheme, Protocol: r.Proto,
		Method: r.Method, Host: hostname, Port: upstreamPort, Path: path, URL: fullURL,
		RequestHeaders: cloneHTTPHeader(reqHeaders), Intercepted: true,
		TLS: tlsInfoForRequest(r, meta),
	}
	finished := false
	finish := func() {
		if finished {
			return
		}
		finished = true
		f.DurationMs = float64(time.Since(start).Microseconds()) / 1000
		p.saveFlow(f, true)
	}
	defer finish()

	if r.Method == http.MethodConnect {
		f.Status = http.StatusMethodNotAllowed
		f.Error = "CONNECT is not supported in transparent mode"
		writeJSONError(w, http.StatusMethodNotAllowed, f.Error)
		return
	}

	reqBody, err := readBufferedBody(r.Body, r.Header, p.cfg.MaxBodyBytes, p.cfg.MaxDecompressedBytes)
	if err != nil {
		f.Status = http.StatusBadRequest
		f.Error = "read request body: " + err.Error()
		writeJSONError(w, http.StatusBadRequest, f.Error)
		return
	}
	reqInput := &rules.RequestInput{
		FlowID: f.ID, ClientIP: clientIP, Scheme: scheme, Protocol: r.Proto,
		Method: r.Method, URL: fullURL, Host: hostname, Port: upstreamPort,
		Path: path, Query: query, Headers: cloneHTTPHeader(reqHeaders),
		Body: append([]byte(nil), reqBody.view...), BodyTruncated: reqBody.BodyTruncated(),
	}
	reqResult := p.engine.ApplyRequest(r.Context(), reqInput)
	f.RuleHits = append(f.RuleHits, reqResult.Hits...)
	f.RequestHeaders = cloneHTTPHeader(reqInput.Headers)
	f.RequestBody = append([]byte(nil), reqInput.Body...)
	f.RequestBodySize = int64(len(reqInput.Body))
	f.RequestBodyTruncated = reqInput.BodyTruncated

	if reqResult.Action == rules.ActionRespond {
		f.Status = reqResult.Status
		f.ShortCircuited = true
		f.ResponseHeaders = cloneHTTPHeader(reqResult.Headers)
		f.ResponseBody = append([]byte(nil), reqResult.Body...)
		f.ResponseBodySize = int64(len(reqResult.Body))
		f.ContentType = reqResult.Headers.Get("Content-Type")
		if err := writeShortCircuit(w, r, reqResult); err != nil {
			f.Error = err.Error()
		}
		return
	}

	if h := reqInput.Headers.Get("Host"); h != "" {
		hostHeader = h
	}
	if isWebSocketUpgrade(reqInput.Headers) {
		p.handleWebSocket(w, r, f, reqInput, reqBody, scheme, dialAddr, hostname, hostHeader, requestURI, finish)
		return
	}

	outReq, err := p.buildUpstreamRequest(r, reqInput, reqBody, scheme, dialAddr, hostname, hostHeader, path, query, upstreamPort)
	f.RequestHeaders = cloneHTTPHeader(reqInput.Headers)
	if err != nil {
		f.Status = http.StatusBadRequest
		f.Error = err.Error()
		writeJSONError(w, http.StatusBadRequest, f.Error)
		return
	}
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		f.Status = http.StatusBadGateway
		f.Error = err.Error()
		writeJSONError(w, http.StatusBadGateway, f.Error)
		return
	}
	p.forwardResponse(w, r, f, reqInput, resp, finish)
}

func (p *Proxy) buildUpstreamRequest(original *http.Request, reqInput *rules.RequestInput, reqBody *bufferedBody, scheme, dialAddr, serverName, hostHeader, path, query string, port int) (*http.Request, error) {
	headers := cloneHTTPHeader(reqInput.Headers)
	if headers == nil {
		headers = make(http.Header)
	}
	headers.Del("Host")
	headers.Del("Content-Length")
	removeHopByHop(headers)

	var (
		body          io.Reader
		contentLength int64
	)
	if reqInput.BodyModified {
		reqBody.view = append([]byte(nil), reqInput.Body...)
		encoded, encoding, err := reqBody.encodedModified()
		if err != nil {
			return nil, fmt.Errorf("encode modified request body: %w", err)
		}
		setBodyHeaders(reqInput.Headers, len(encoded), encoding)
		setBodyHeaders(headers, len(encoded), encoding)
		headers.Del("Content-Length")
		body = bytes.NewReader(encoded)
		contentLength = int64(len(encoded))
	} else if reqBody.truncated {
		body = reqBody.streamOriginal()
		contentLength = original.ContentLength
		if contentLength < 0 {
			contentLength = -1
		}
	} else if len(reqBody.raw) > 0 || (original.Body != nil && original.Body != http.NoBody && original.ContentLength != 0) {
		body = bytes.NewReader(reqBody.raw)
		contentLength = int64(len(reqBody.raw))
		if original.ContentLength >= 0 {
			contentLength = original.ContentLength
		}
	} else {
		body = nil
		contentLength = 0
	}

	urlHost := serverName
	if port > 0 {
		defaultPort := 80
		if scheme == "https" {
			defaultPort = 443
		}
		if port != defaultPort {
			urlHost = net.JoinHostPort(serverName, strconv.Itoa(port))
		}
	}
	u := &url.URL{
		Scheme:   scheme,
		Host:     urlHost,
		Path:     path,
		RawQuery: query,
	}
	if original.URL != nil && original.URL.RawPath != "" {
		u.RawPath = original.URL.RawPath
	}
	outReq := &http.Request{
		Method:        original.Method,
		URL:           u,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        headers,
		Host:          hostHeader,
		Body:          io.NopCloser(body),
		ContentLength: contentLength,
	}
	if body == nil {
		outReq.Body = nil
	}
	meta := upstreamMeta{DialAddr: dialAddr, ServerName: serverName, TLS: scheme == "https"}
	return outReq.WithContext(withUpstreamMeta(original.Context(), meta)), nil
}

func (p *Proxy) forwardResponse(w http.ResponseWriter, r *http.Request, f *flow.Flow, reqInput *rules.RequestInput, resp *http.Response, finish func()) {
	defer resp.Body.Close()
	f.Status = resp.StatusCode
	f.ResponseHeaders = cloneHTTPHeader(resp.Header)
	streaming := isStreamingResponse(resp.Header)
	var body *bufferedBody
	if streaming {
		body = newStreamingBody(resp.Header, resp.Body)
	} else {
		var err error
		body, err = readBufferedBody(resp.Body, resp.Header, p.cfg.MaxBodyBytes, p.cfg.MaxDecompressedBytes)
		if err != nil {
			f.Status = http.StatusBadGateway
			f.Error = "read upstream response body: " + err.Error()
			writeJSONError(w, http.StatusBadGateway, f.Error)
			finish()
			return
		}
	}
	respInput := &rules.ResponseInput{
		Status: resp.StatusCode, Headers: cloneHTTPHeader(resp.Header),
		Body: append([]byte(nil), body.view...), BodyTruncated: body.BodyTruncated(),
	}
	result := p.engine.ApplyResponse(r.Context(), reqInput, respInput)
	f.RuleHits = append(f.RuleHits, result.Hits...)
	f.Status = respInput.Status
	f.ResponseHeaders = cloneHTTPHeader(respInput.Headers)
	f.ResponseBody = append([]byte(nil), respInput.Body...)
	f.ResponseBodySize = int64(len(respInput.Body))
	f.ResponseBodyTruncated = respInput.BodyTruncated
	f.ContentType = respInput.Headers.Get("Content-Type")
	if respInput.BodyModified {
		body.view = append([]byte(nil), respInput.Body...)
	}
	if err := writeResponse(w, r, resp, body, respInput, streaming); err != nil {
		f.Error = err.Error()
	}
	f.ResponseHeaders = cloneHTTPHeader(respInput.Headers)
	f.ResponseBody = append([]byte(nil), respInput.Body...)
	f.ResponseBodySize = int64(len(respInput.Body))
	f.ResponseBodyTruncated = respInput.BodyTruncated
	f.ContentType = respInput.Headers.Get("Content-Type")
	finish()
}

func (p *Proxy) handleWebSocket(w http.ResponseWriter, r *http.Request, f *flow.Flow, reqInput *rules.RequestInput, reqBody *bufferedBody, scheme, dialAddr, serverName, hostHeader, requestURI string, finish func()) {
	if r.ProtoMajor >= 2 {
		f.Status = http.StatusNotImplemented
		f.Error = "WebSocket over HTTP/2 is not supported by the transparent proxy; use HTTP/1.1"
		writeJSONError(w, http.StatusNotImplemented, f.Error)
		return
	}
	meta := upstreamMeta{DialAddr: dialAddr, ServerName: serverName, TLS: scheme == "https"}
	var upstream net.Conn
	var err error
	if scheme == "https" {
		upstream, err = dialUpstreamTLS(r.Context(), meta, "http/1.1")
	} else {
		upstream, err = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext(r.Context(), "tcp", dialAddr)
	}
	if err != nil {
		f.Status = http.StatusBadGateway
		f.Error = err.Error()
		writeJSONError(w, http.StatusBadGateway, f.Error)
		return
	}
	defer upstream.Close()

	headers := cloneHTTPHeader(reqInput.Headers)
	headers.Del("Host")
	headers.Del("Content-Length")
	headers.Del("Proxy-Connection")
	headers.Del("Proxy-Authorization")
	headers.Del("Proxy-Authenticate")
	headers.Del("Keep-Alive")
	headers.Del("Te")
	headers.Del("Trailer")
	headers.Del("Transfer-Encoding")
	var raw bytes.Buffer
	fmt.Fprintf(&raw, "%s %s HTTP/1.1\r\n", r.Method, requestURI)
	if hostHeader != "" {
		fmt.Fprintf(&raw, "Host: %s\r\n", hostHeader)
	}
	if err := headers.Write(&raw); err != nil {
		f.Status = http.StatusBadRequest
		f.Error = err.Error()
		writeJSONError(w, http.StatusBadRequest, f.Error)
		return
	}
	raw.WriteString("\r\n")
	if reqInput.BodyModified {
		reqBody.view = append([]byte(nil), reqInput.Body...)
		encoded, encoding, err := reqBody.encodedModified()
		if err != nil {
			f.Status = http.StatusBadRequest
			f.Error = err.Error()
			writeJSONError(w, http.StatusBadRequest, f.Error)
			return
		}
		setBodyHeaders(reqInput.Headers, len(encoded), encoding)
		raw.Write(encoded)
	} else if reqBody.truncated {
		_, _ = io.Copy(&raw, reqBody.streamOriginal())
	} else {
		raw.Write(reqBody.raw)
	}
	if _, err := upstream.Write(raw.Bytes()); err != nil {
		f.Status = http.StatusBadGateway
		f.Error = err.Error()
		writeJSONError(w, http.StatusBadGateway, f.Error)
		return
	}

	upReader := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(upReader, &http.Request{Method: r.Method})
	if err != nil {
		f.Status = http.StatusBadGateway
		f.Error = err.Error()
		writeJSONError(w, http.StatusBadGateway, f.Error)
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		p.forwardResponse(w, r, f, reqInput, resp, finish)
		return
	}

	respInput := &rules.ResponseInput{
		Status: resp.StatusCode, Headers: cloneHTTPHeader(resp.Header), BodyTruncated: true,
	}
	result := p.engine.ApplyResponse(r.Context(), reqInput, respInput)
	f.RuleHits = append(f.RuleHits, result.Hits...)
	f.Status = respInput.Status
	f.ResponseHeaders = cloneHTTPHeader(respInput.Headers)
	f.ContentType = respInput.Headers.Get("Content-Type")
	f.ResponseBodyTruncated = true

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		f.Status = http.StatusNotImplemented
		f.Error = "HTTP server does not support connection hijacking"
		writeJSONError(w, http.StatusNotImplemented, f.Error)
		return
	}
	clientConn, rw, err := hijacker.Hijack()
	if err != nil {
		f.Status = http.StatusBadGateway
		f.Error = err.Error()
		return
	}
	outHeaders := cloneHTTPHeader(respInput.Headers)
	outHeaders.Del("Content-Length")
	outHeaders.Del("Transfer-Encoding")
	var response bytes.Buffer
	fmt.Fprintf(&response, "HTTP/1.1 %d %s\r\n", respInput.Status, http.StatusText(respInput.Status))
	_ = outHeaders.Write(&response)
	response.WriteString("\r\n")
	if _, err := rw.Write(response.Bytes()); err != nil {
		_ = clientConn.Close()
		f.Error = err.Error()
		finish()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = clientConn.Close()
		f.Error = err.Error()
		finish()
		return
	}
	finish()
	relayWithReaders(clientConn, rw.Reader, upstream, upReader)
}

func relayWithReaders(client net.Conn, clientReader io.Reader, upstream net.Conn, upstreamReader io.Reader) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(client, upstreamReader)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		done <- struct{}{}
	}()
	<-done
	_ = client.Close()
	_ = upstream.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

func writeShortCircuit(w http.ResponseWriter, r *http.Request, result rules.RequestResult) error {
	headers := cloneHTTPHeader(result.Headers)
	if headers == nil {
		headers = make(http.Header)
	}
	removeHopByHop(headers)
	if len(result.Body) > 0 && headers.Get("Content-Type") == "" {
		headers.Set("Content-Type", http.DetectContentType(result.Body))
	}
	headers.Set("Content-Length", strconv.Itoa(len(result.Body)))
	headers.Del("Transfer-Encoding")
	copyHeader(w.Header(), headers)
	status := result.Status
	if status < 100 || status > 599 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if responseHasBody(r.Method, status) && len(result.Body) > 0 {
		_, err := w.Write(result.Body)
		return err
	}
	return nil
}

func writeResponse(w http.ResponseWriter, r *http.Request, resp *http.Response, body *bufferedBody, respInput *rules.ResponseInput, streaming bool) error {
	headers := cloneHTTPHeader(respInput.Headers)
	if headers == nil {
		headers = make(http.Header)
	}
	removeHopByHop(headers)
	status := respInput.Status
	if status < 100 || status > 599 {
		status = resp.StatusCode
	}
	if respInput.BodyModified {
		encoded, encoding, err := body.encodedModified()
		if err != nil {
			return fmt.Errorf("encode modified response body: %w", err)
		}
		setBodyHeaders(headers, len(encoded), encoding)
		setBodyHeaders(respInput.Headers, len(encoded), encoding)
		copyHeader(w.Header(), headers)
		w.WriteHeader(status)
		if responseHasBody(r.Method, status) && len(encoded) > 0 {
			_, err = w.Write(encoded)
			return err
		}
		return nil
	}
	copyHeader(w.Header(), headers)
	w.WriteHeader(status)
	if !responseHasBody(r.Method, status) {
		return nil
	}
	reader := body.streamOriginal()
	if streaming || body.truncated {
		return copyFlush(w, reader)
	}
	_, err := io.Copy(w, reader)
	return err
}

func copyFlush(w http.ResponseWriter, reader io.Reader) error {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, readErr := reader.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return writeErr
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	payload, _ := json.Marshal(map[string]string{"error": message})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func responseHasBody(method string, status int) bool {
	if strings.EqualFold(method, http.MethodHead) {
		return false
	}
	if status >= 100 && status < 200 {
		return false
	}
	return status != http.StatusNoContent && status != http.StatusNotModified
}

func isWebSocketUpgrade(headers http.Header) bool {
	if !strings.EqualFold(strings.TrimSpace(headers.Get("Upgrade")), "websocket") {
		return false
	}
	for _, value := range headers.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

func isStreamingResponse(headers http.Header) bool {
	contentType := strings.ToLower(strings.TrimSpace(headers.Get("Content-Type")))
	for _, prefix := range []string{
		"text/event-stream",
		"application/x-ndjson",
		"application/stream+json",
		"multipart/x-mixed-replace",
		"video/",
		"audio/",
		"application/vnd.apple.mpegurl",
		"application/x-mpegurl",
		"application/dash+xml",
		"application/ogg",
	} {
		if strings.HasPrefix(contentType, prefix) {
			return true
		}
	}
	return false
}

func tlsInfoForRequest(r *http.Request, meta *connMeta) flow.TLSInfo {
	info := flow.TLSInfo{}
	if meta != nil {
		info.ServerName = meta.SNI
		info.OriginCerts = meta.OriginCerts
		info.OriginCommonName = meta.OriginCommonName
		info.OriginDNSNames = append([]string(nil), meta.OriginDNSNames...)
	}
	if r.TLS != nil {
		info.Version = tls.VersionName(r.TLS.Version)
		info.CipherSuite = tls.CipherSuiteName(r.TLS.CipherSuite)
		info.ALPN = r.TLS.NegotiatedProtocol
		if info.ServerName == "" {
			info.ServerName = r.TLS.ServerName
		}
	}
	return info
}

func newFlowID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func remoteIPAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.Trim(addr, "[]")
	}
	return strings.Trim(host, "[]")
}

func remotePortAddr(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(port)
	return n
}

package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"
)

type upstreamMeta struct {
	DialAddr   string
	ServerName string
	TLS        bool
}

type upstreamMetaKey struct{}

func withUpstreamMeta(ctx context.Context, meta upstreamMeta) context.Context {
	return context.WithValue(ctx, upstreamMetaKey{}, meta)
}

func upstreamMetaFromContext(ctx context.Context) (upstreamMeta, bool) {
	meta, ok := ctx.Value(upstreamMetaKey{}).(upstreamMeta)
	return meta, ok
}

func newUpstreamTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		meta, ok := upstreamMetaFromContext(ctx)
		if !ok || meta.DialAddr == "" {
			return dialer.DialContext(ctx, network, addr)
		}
		return dialer.DialContext(ctx, network, meta.DialAddr)
	}
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		meta, ok := upstreamMetaFromContext(ctx)
		if !ok || meta.DialAddr == "" {
			return nil, errors.New("missing upstream metadata")
		}
		raw, err := dialer.DialContext(ctx, network, meta.DialAddr)
		if err != nil {
			return nil, err
		}
		serverName := meta.ServerName
		if serverName == "" {
			return nil, errors.New("missing upstream server name")
		}
		config := &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
		}
		tlsConn := tls.Client(raw, config)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return transport
}

func dialUpstreamTLS(ctx context.Context, meta upstreamMeta, alpn ...string) (*tls.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", meta.DialAddr)
	if err != nil {
		return nil, err
	}
	if len(alpn) == 0 {
		alpn = []string{"http/1.1"}
	}
	config := &tls.Config{
		ServerName: meta.ServerName,
		MinVersion: tls.VersionTLS12,
		NextProtos: alpn,
	}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

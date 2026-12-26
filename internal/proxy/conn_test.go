package proxy

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func testTLSRecord(payload []byte) []byte {
	record := make([]byte, 5+len(payload))
	record[0] = 0x16
	record[1] = 0x03
	record[2] = 0x01
	binary.BigEndian.PutUint16(record[3:5], uint16(len(payload)))
	copy(record[5:], payload)
	return record
}

func testClientHelloBody(serverName string, ech bool) []byte {
	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)          // session ID length
	body = append(body, 0x00, 0x02) // cipher suites length
	body = append(body, 0x13, 0x01)
	body = append(body, 0x01, 0x00) // compression methods

	var extensions []byte
	if serverName != "" {
		name := []byte(serverName)
		listLen := 3 + len(name)
		sni := []byte{byte(listLen >> 8), byte(listLen), 0, byte(len(name) >> 8), byte(len(name))}
		sni = append(sni, name...)
		extensions = append(extensions, 0x00, 0x00, byte(len(sni)>>8), byte(len(sni)))
		extensions = append(extensions, sni...)
	}
	if ech {
		extensions = append(extensions, 0xfe, 0x0d, 0x00, 0x01, 0x00)
	}
	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)
	return body
}

func testClientHelloRecord(serverName string, ech bool) []byte {
	body := testClientHelloBody(serverName, ech)
	handshake := []byte{
		0x01,
		byte(len(body) >> 16),
		byte(len(body) >> 8),
		byte(len(body)),
	}
	handshake = append(handshake, body...)
	return testTLSRecord(handshake)
}

func readHelloFromBytes(t *testing.T, data []byte) ([]byte, helloInfo, error) {
	t.Helper()
	writer, reader := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = writer.Write(data)
		_ = writer.Close()
	}()
	consumed, info, err := readClientHello(reader, maxClientHelloBytes)
	_ = reader.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ClientHello writer did not finish")
	}
	return consumed, info, err
}

func TestReadClientHelloFromGoTLSClient(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	handshakeErr := make(chan error, 1)
	go func() {
		client := tls.Client(clientConn, &tls.Config{
			ServerName:         "real.example.com",
			InsecureSkipVerify: true,
		})
		handshakeErr <- client.Handshake()
	}()

	consumed, info, err := readClientHello(serverConn, maxClientHelloBytes)
	if err != nil {
		t.Fatalf("readClientHello: %v", err)
	}
	if len(consumed) == 0 {
		t.Fatal("readClientHello returned no consumed bytes")
	}
	if !info.IsTLS {
		t.Fatal("readClientHello did not identify TLS")
	}
	if info.ServerName != "real.example.com" {
		t.Fatalf("ServerName = %q, want %q", info.ServerName, "real.example.com")
	}

	_ = serverConn.Close()
	_ = clientConn.Close()
	select {
	case <-handshakeErr:
	case <-time.After(time.Second):
		t.Fatal("TLS client did not exit after connection close")
	}
}

func TestReadClientHelloHandlesMultipleRecords(t *testing.T) {
	record := testClientHelloRecord("multi.example.com", false)
	payload := record[5:]
	split := len(payload) / 2
	want := append(testTLSRecord(payload[:split]), testTLSRecord(payload[split:])...)

	consumed, info, err := readHelloFromBytes(t, want)
	if err != nil {
		t.Fatalf("readClientHello: %v", err)
	}
	if !bytes.Equal(consumed, want) {
		t.Fatalf("consumed %d bytes, want %d", len(consumed), len(want))
	}
	if info.ServerName != "multi.example.com" {
		t.Fatalf("ServerName = %q, want %q", info.ServerName, "multi.example.com")
	}
}

func TestReadClientHelloPreservesNonTLSBytes(t *testing.T) {
	data := []byte("GET /")
	consumed, info, err := readHelloFromBytes(t, data)
	if err != nil {
		t.Fatalf("readClientHello: %v", err)
	}
	if info.IsTLS {
		t.Fatal("non-TLS traffic was identified as TLS")
	}
	if !bytes.Equal(consumed, data) {
		t.Fatalf("consumed = %q, want %q", consumed, data)
	}
}

func TestReadClientHelloReturnsConsumedOnTruncatedRecord(t *testing.T) {
	record := testTLSRecord([]byte{0x01, 0x00, 0x00, 0x20, 0x00})
	record[3], record[4] = 0x00, 0x20
	data := append(record[:5], record[5:]...)

	consumed, info, err := readHelloFromBytes(t, data)
	if err == nil {
		t.Fatal("readClientHello succeeded on a truncated record")
	}
	if !info.IsTLS {
		t.Fatal("truncated TLS record was not identified as TLS")
	}
	if !bytes.Equal(consumed, data) {
		t.Fatalf("consumed %d bytes, want all %d input bytes", len(consumed), len(data))
	}
}

func TestParseClientHelloNoSNI(t *testing.T) {
	info, err := parseClientHello(testClientHelloBody("", false))
	if err != nil {
		t.Fatalf("parseClientHello: %v", err)
	}
	if info.ServerName != "" {
		t.Fatalf("ServerName = %q, want empty", info.ServerName)
	}
	if info.HasECH {
		t.Fatal("HasECH = true, want false")
	}
}

func TestParseClientHelloDetectsECH(t *testing.T) {
	info, err := parseClientHello(testClientHelloBody("public.example.com", true))
	if err != nil {
		t.Fatalf("parseClientHello: %v", err)
	}
	if !info.HasECH {
		t.Fatal("HasECH = false, want true")
	}
	if info.ServerName != "public.example.com" {
		t.Fatalf("ServerName = %q, want %q", info.ServerName, "public.example.com")
	}
}

func TestNormalizeSNI(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "domain", in: " Example.COM. ", want: "example.com"},
		{name: "subdomain", in: "api.example.com", want: "api.example.com"},
		{name: "underscore", in: "service_name.example.com", want: "service_name.example.com"},
		{name: "ipv4", in: "1.2.3.4", want: ""},
		{name: "ipv6", in: "2001:db8::1", want: ""},
		{name: "leading dot", in: ".example.com", want: ""},
		{name: "empty label", in: "a..example.com", want: ""},
		{name: "space", in: "bad host.example.com", want: ""},
		{name: "too long", in: strings.Repeat("a", 254), want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizeSNI(tt.in); got != tt.want {
				t.Fatalf("normalizeSNI(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestDomainAllowed(t *testing.T) {
	patterns := []string{"apple.com", "*.example.net", ".internal.test", "exact.test"}
	tests := []struct {
		host string
		want bool
	}{
		{host: "apple.com", want: true},
		{host: "www.apple.com", want: true},
		{host: "evilapple.com", want: false},
		{host: "apple.com.evil.test", want: false},
		{host: "a.example.net", want: true},
		{host: "a.b.example.net", want: true},
		{host: "example.net", want: false},
		{host: "api.internal.test", want: true},
		{host: "exact.test", want: true},
		{host: "", want: false},
	}
	for _, tt := range tests {
		if got := domainAllowed(tt.host, patterns); got != tt.want {
			t.Fatalf("domainAllowed(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
	if !domainAllowed("anything.example", []string{"*"}) {
		t.Fatal("wildcard bypass did not match")
	}
}

func TestRejectionCache(t *testing.T) {
	cache := newRejectionCache(time.Minute)
	cache.Add("192.168.0.47", "Example.COM")
	if !cache.Has("192.168.0.47", " example.com ") {
		t.Fatal("rejection cache did not match normalized key")
	}
	if cache.Has("192.168.0.48", "example.com") {
		t.Fatal("rejection cache matched a different client")
	}
	if cache.Has("192.168.0.47", "other.example.com") {
		t.Fatal("rejection cache matched a different host")
	}
}

func TestRejectionCacheExpires(t *testing.T) {
	cache := newRejectionCache(time.Minute)
	cache.Add("192.168.0.47", "example.com")
	cache.mu.Lock()
	cache.items[cache.key("192.168.0.47", "example.com")] = time.Now().Add(-time.Second)
	cache.mu.Unlock()
	if cache.Has("192.168.0.47", "example.com") {
		t.Fatal("expired rejection cache entry still matched")
	}
}

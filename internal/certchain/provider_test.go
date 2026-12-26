package certchain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"reflect"
	"testing"
	"time"
)

func testOriginLeaf(t *testing.T, commonName string, dnsNames []string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCertificateInfoExtractsCommonNameAndDNSNames(t *testing.T) {
	der := testOriginLeaf(t, "example.com", []string{"example.com", "*.example.com", "api.example.com"})
	info := certificateInfo([][]byte{der})
	if info.CommonName != "example.com" {
		t.Fatalf("CommonName = %q, want example.com", info.CommonName)
	}
	want := []string{"*.example.com", "api.example.com"}
	if !reflect.DeepEqual(info.DNSNames, want) {
		t.Fatalf("DNSNames = %#v, want %#v", info.DNSNames, want)
	}
}

func TestCertificateForHostReturnsOriginInfoOnVerificationFailure(t *testing.T) {
	der := testOriginLeaf(t, "bing.com", []string{"bing.com", "*.bing.com"})
	p := &Provider{
		fetch: func(context.Context, string, int) ([][]byte, error) {
			return [][]byte{der}, nil
		},
		verify:   true,
		cache:    make(map[string]*originEntry),
		inflight: make(map[string]*originCall),
		ttl:      time.Minute,
		max:      8,
	}

	for attempt := 0; attempt < 2; attempt++ {
		cert, count, info, err := p.CertificateForHost(context.Background(), "202.89.233.101", 443)
		if err == nil {
			t.Fatal("CertificateForHost succeeded, want hostname verification failure")
		}
		if cert != nil {
			t.Fatal("CertificateForHost returned a certificate after verification failure")
		}
		if count != 1 {
			t.Fatalf("origin certificate count = %d, want 1", count)
		}
		if info.CommonName != "bing.com" || !reflect.DeepEqual(info.DNSNames, []string{"*.bing.com"}) {
			t.Fatalf("origin info = %#v, want CN bing.com and SAN *.bing.com", info)
		}
	}
}

func TestCertificateForHostReturnsOriginInfoOnSuccess(t *testing.T) {
	der := testOriginLeaf(t, "example.com", []string{"example.com"})
	p := &Provider{
		identity: &Identity{MalformedLeafDER: []byte{0x30, 0x00}},
		fetch: func(context.Context, string, int) ([][]byte, error) {
			return [][]byte{der}, nil
		},
		verify:   false,
		cache:    make(map[string]*originEntry),
		inflight: make(map[string]*originCall),
		ttl:      time.Minute,
		max:      8,
	}

	cert, count, info, err := p.CertificateForHost(context.Background(), "example.com", 443)
	if err != nil {
		t.Fatalf("CertificateForHost: %v", err)
	}
	if cert == nil || count != 1 {
		t.Fatalf("cert = %v, count = %d, want certificate and count 1", cert, count)
	}
	if info.CommonName != "example.com" || len(info.DNSNames) != 0 {
		t.Fatalf("origin info = %#v, want CN example.com with no extra SAN", info)
	}
}

func TestNewProviderValidatesCertificateMode(t *testing.T) {
	rootCA := &RootCA{}
	identity := &Identity{}
	tests := []struct {
		name     string
		identity *Identity
		rootCA   *RootCA
		mode     string
		wantMode string
		wantErr  bool
	}{
		{name: "default rootca", rootCA: rootCA, wantMode: ModeRootCA},
		{name: "default malformed", identity: identity, wantMode: ModeMalformed},
		{name: "explicit rootca", rootCA: rootCA, mode: ModeRootCA, wantMode: ModeRootCA},
		{name: "explicit malformed", identity: identity, mode: ModeMalformed, wantMode: ModeMalformed},
		{name: "rootca missing ca", identity: identity, mode: ModeRootCA, wantErr: true},
		{name: "malformed missing identity", rootCA: rootCA, mode: ModeMalformed, wantErr: true},
		{name: "unsupported", rootCA: rootCA, identity: identity, mode: "legacy", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := NewProvider(tt.identity, tt.rootCA, tt.mode)
			if tt.wantErr {
				if err == nil {
					t.Fatal("NewProvider succeeded, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
			if got := p.Mode(); got != tt.wantMode {
				t.Fatalf("Mode() = %q, want %q", got, tt.wantMode)
			}
		})
	}
}

func TestRootCAModeReturnsNormalLeafCertificate(t *testing.T) {
	ca, err := GenerateRootCA()
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProvider(nil, ca, ModeRootCA)
	if err != nil {
		t.Fatal(err)
	}
	p.verify = false
	originDER := testOriginLeaf(t, "app.example.com", []string{"app.example.com"})
	p.fetch = func(context.Context, string, int) ([][]byte, error) {
		return [][]byte{originDER}, nil
	}

	cert, count, info, err := p.CertificateForHost(context.Background(), "app.example.com", 443)
	if err != nil {
		t.Fatalf("CertificateForHost: %v", err)
	}
	if cert == nil || count != 1 {
		t.Fatalf("cert = %v, count = %d, want certificate and one origin cert", cert, count)
	}
	if info.CommonName != "app.example.com" {
		t.Fatalf("origin CommonName = %q, want app.example.com", info.CommonName)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{
		DNSName:   "app.example.com",
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("issued certificate did not verify against root CA: %v", err)
	}
}

func TestRootCAModeStillRejectsInvalidOriginChain(t *testing.T) {
	ca, err := GenerateRootCA()
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProvider(nil, ca, ModeRootCA)
	if err != nil {
		t.Fatal(err)
	}
	originDER := testOriginLeaf(t, "untrusted.example.com", []string{"untrusted.example.com"})
	p.fetch = func(context.Context, string, int) ([][]byte, error) {
		return [][]byte{originDER}, nil
	}

	cert, count, info, err := p.CertificateForHost(context.Background(), "untrusted.example.com", 443)
	if err == nil {
		t.Fatal("CertificateForHost succeeded with an untrusted origin chain")
	}
	if cert != nil {
		t.Fatal("CertificateForHost returned a leaf after origin verification failure")
	}
	if count != 1 || info.CommonName != "untrusted.example.com" {
		t.Fatalf("origin metadata = count %d, %#v", count, info)
	}
}

func TestMalformedModePreservesLegacyChain(t *testing.T) {
	malformed := []byte{0x30, 0x00}
	identity := &Identity{MalformedLeafDER: malformed}
	p, err := NewProvider(identity, nil, ModeMalformed)
	if err != nil {
		t.Fatal(err)
	}
	p.verify = false
	originDER := testOriginLeaf(t, "legacy.example.com", []string{"legacy.example.com"})
	p.fetch = func(context.Context, string, int) ([][]byte, error) {
		return [][]byte{originDER}, nil
	}

	cert, count, _, err := p.CertificateForHost(context.Background(), "legacy.example.com", 443)
	if err != nil {
		t.Fatalf("CertificateForHost: %v", err)
	}
	if cert == nil || count != 1 {
		t.Fatalf("cert = %v, count = %d, want certificate and one origin cert", cert, count)
	}
	if len(cert.Certificate) != 2 {
		t.Fatalf("legacy chain length = %d, want 2", len(cert.Certificate))
	}
	if !reflect.DeepEqual(cert.Certificate[0], malformed) {
		t.Fatalf("legacy chain first certificate = %x, want %x", cert.Certificate[0], malformed)
	}
}

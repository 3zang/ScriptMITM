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

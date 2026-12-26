package certchain

import (
	"bytes"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLoadOrCreateRootCAPersistsAndProtectsKey(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateRootCA(dir)
	if err != nil {
		t.Fatalf("first LoadOrCreateRootCA: %v", err)
	}
	second, err := LoadOrCreateRootCA(dir)
	if err != nil {
		t.Fatalf("second LoadOrCreateRootCA: %v", err)
	}
	if first.FingerprintSHA256() != second.FingerprintSHA256() {
		t.Fatalf("fingerprint changed across reload: %q != %q", first.FingerprintSHA256(), second.FingerprintSHA256())
	}
	if !bytes.Equal(first.CertDER, second.CertDER) {
		t.Fatal("root CA certificate changed across reload")
	}
	if !second.Cert.IsCA || second.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("loaded certificate is not a signing CA")
	}
	if second.LeafKey == nil {
		t.Fatal("loaded root CA has no leaf key")
	}
	caPub, ok := second.Cert.PublicKey.(*rsa.PublicKey)
	if !ok || !caPub.Equal(&second.Key.PublicKey) {
		t.Fatal("loaded root CA key does not match certificate")
	}
	if second.Key.PublicKey.Equal(&second.LeafKey.PublicKey) {
		t.Fatal("root CA key and leaf key must be different")
	}
	for _, name := range []string{rootCAKeyFile, rootCACertFile, rootCADERFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected %s to exist: %v", name, err)
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, rootCAKeyFile))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("root CA key permissions = %o, want 600", got)
		}
	}
}

func TestLoadOrCreateRootCADoesNotReplaceIncompleteIdentity(t *testing.T) {
	dir := t.TempDir()
	ca, err := GenerateRootCA()
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, rootCAKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateRootCA(dir); err == nil {
		t.Fatal("LoadOrCreateRootCA succeeded with a missing certificate")
	}
	if _, err := os.Stat(filepath.Join(dir, rootCACertFile)); !os.IsNotExist(err) {
		t.Fatalf("missing root CA certificate was unexpectedly created: %v", err)
	}
}

func TestIssueLeafVerifiesForDNSAndIP(t *testing.T) {
	ca, err := GenerateRootCA()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)

	tests := []struct {
		name string
		host string
		ip   bool
	}{
		{name: "dns", host: "app.example.com"},
		{name: "ip", host: "192.168.0.10", ip: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leaf, err := ca.IssueLeaf(tt.host)
			if err != nil {
				t.Fatalf("IssueLeaf: %v", err)
			}
			if leaf.Leaf == nil {
				t.Fatal("issued tls.Certificate has no parsed Leaf")
			}
			if leaf.Leaf.IsCA {
				t.Fatal("issued leaf certificate has IsCA=true")
			}
			if len(leaf.Leaf.ExtKeyUsage) != 1 || leaf.Leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
				t.Fatalf("leaf ExtKeyUsage = %#v, want serverAuth", leaf.Leaf.ExtKeyUsage)
			}
			if tt.ip {
				if len(leaf.Leaf.IPAddresses) != 1 || !leaf.Leaf.IPAddresses[0].Equal(net.ParseIP(tt.host)) {
					t.Fatalf("leaf IP SANs = %#v, want %s", leaf.Leaf.IPAddresses, tt.host)
				}
			} else if len(leaf.Leaf.DNSNames) != 1 || leaf.Leaf.DNSNames[0] != tt.host {
				t.Fatalf("leaf DNS SANs = %#v, want %s", leaf.Leaf.DNSNames, tt.host)
			}
			chains, err := leaf.Leaf.Verify(x509.VerifyOptions{
				DNSName:   tt.host,
				Roots:     roots,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if len(chains) != 1 || len(chains[0]) != 2 {
				t.Fatalf("verified chains = %#v, want one leaf+root chain", chains)
			}
		})
	}
}

func TestIssuedLeafCompletesTLSHandshake(t *testing.T) {
	ca, err := GenerateRootCA()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.IssueLeaf("app.example.com")
	if err != nil {
		t.Fatal(err)
	}

	serverConn, clientConn := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = serverConn.SetDeadline(deadline)
	_ = clientConn.SetDeadline(deadline)
	defer serverConn.Close()
	defer clientConn.Close()

	serverErr := make(chan error, 1)
	go func() {
		server := tls.Server(serverConn, &tls.Config{
			Certificates: []tls.Certificate{*leaf},
			MinVersion:   tls.VersionTLS12,
		})
		serverErr <- server.Handshake()
	}()

	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	client := tls.Client(clientConn, &tls.Config{
		RootCAs:    roots,
		ServerName: "app.example.com",
		MinVersion: tls.VersionTLS12,
	})
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if len(client.ConnectionState().VerifiedChains) == 0 {
		t.Fatal("TLS client did not verify the issued leaf certificate")
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
}

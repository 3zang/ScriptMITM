package certchain

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	RootCACommonName   = "ScriptMitm Root CA"
	RootCAOrganization = "ScriptMitm"

	rootCAKeyFile  = "rootca-key.pem"
	rootCACertFile = "rootca-cert.pem"
	rootCADERFile  = "rootca-cert.der"

	rootCAValidity     = 10 * 365 * 24 * time.Hour
	leafCertificateTTL = 30 * 24 * time.Hour
	rootCAKeyBits      = 2048
)

// RootCA is the long-lived project CA used by the rootca certificate mode.
// LeafKey is generated per process and is only used to sign dynamic leaf
// certificates; it is intentionally not persisted.
type RootCA struct {
	Key     *rsa.PrivateKey
	LeafKey *rsa.PrivateKey
	Cert    *x509.Certificate
	CertDER []byte
	CertPEM []byte
}

// RootCAInfo is safe to expose through the web console. It never contains key
// material.
type RootCAInfo struct {
	Subject           string    `json:"subject"`
	FingerprintSHA256 string    `json:"fingerprintSha256"`
	NotBefore         time.Time `json:"notBefore"`
	NotAfter          time.Time `json:"notAfter"`
}

var rootCAMu sync.Mutex

// LoadOrCreateRootCA loads the persistent project root CA. If both the key and
// certificate are absent, a new CA is generated and written to dataDir. An
// existing but invalid CA is never silently replaced, because replacing it
// would invalidate every client that already trusts the old CA.
func LoadOrCreateRootCA(dataDir string) (*RootCA, error) {
	rootCAMu.Lock()
	defer rootCAMu.Unlock()

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dataDir, rootCAKeyFile)
	certPath := filepath.Join(dataDir, rootCACertFile)
	derPath := filepath.Join(dataDir, rootCADERFile)

	keyPEM, keyErr := os.ReadFile(keyPath)
	certPEM, certErr := os.ReadFile(certPath)
	certDER, derErr := os.ReadFile(derPath)

	if errors.Is(keyErr, os.ErrNotExist) && errors.Is(certErr, os.ErrNotExist) && errors.Is(derErr, os.ErrNotExist) {
		ca, err := GenerateRootCA()
		if err != nil {
			return nil, err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(ca.Key)
		if err != nil {
			return nil, err
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		if err := atomicWrite(keyPath, keyPEM, 0o600); err != nil {
			return nil, err
		}
		if err := atomicWrite(certPath, ca.CertPEM, 0o644); err != nil {
			return nil, err
		}
		if err := atomicWrite(derPath, ca.CertDER, 0o644); err != nil {
			return nil, err
		}
		return ca, nil
	}

	if keyErr != nil {
		return nil, fmt.Errorf("read root CA key: %w", keyErr)
	}
	if certErr != nil && !errors.Is(certErr, os.ErrNotExist) {
		return nil, fmt.Errorf("read root CA certificate: %w", certErr)
	}
	if derErr != nil && !errors.Is(derErr, os.ErrNotExist) {
		return nil, fmt.Errorf("read root CA DER certificate: %w", derErr)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("invalid root CA key PEM")
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse root CA key: %w", err)
	}
	key, ok := keyAny.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("root CA key is not RSA")
	}
	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("invalid root CA key: %w", err)
	}

	var cert *x509.Certificate
	switch {
	case certErr == nil:
		certBlock, _ := pem.Decode(certPEM)
		if certBlock == nil {
			return nil, errors.New("invalid root CA certificate PEM")
		}
		cert, err = x509.ParseCertificate(certBlock.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse root CA certificate: %w", err)
		}
		if derErr == nil && !bytes.Equal(cert.Raw, certDER) {
			return nil, errors.New("root CA PEM and DER files do not match")
		}
	case derErr == nil:
		cert, err = x509.ParseCertificate(certDER)
		if err != nil {
			return nil, fmt.Errorf("parse root CA DER certificate: %w", err)
		}
		certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		if err := atomicWrite(certPath, certPEM, 0o644); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("root CA key exists but root CA certificate is missing")
	}

	if derErr != nil {
		certDER = append([]byte(nil), cert.Raw...)
		if err := atomicWrite(derPath, certDER, 0o644); err != nil {
			return nil, err
		}
	}

	ca := &RootCA{
		Key:     key,
		Cert:    cert,
		CertDER: append([]byte(nil), cert.Raw...),
		CertPEM: append([]byte(nil), certPEM...),
	}
	if err := validateRootCA(ca); err != nil {
		return nil, err
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, rootCAKeyBits)
	if err != nil {
		return nil, fmt.Errorf("generate root CA leaf key: %w", err)
	}
	ca.LeafKey = leafKey
	return ca, nil
}

// GenerateRootCA creates a new self-signed RSA root CA and a per-process leaf
// key. It does not write anything to disk.
func GenerateRootCA() (*RootCA, error) {
	key, err := rsa.GenerateKey(rand.Reader, rootCAKeyBits)
	if err != nil {
		return nil, fmt.Errorf("generate root CA key: %w", err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, rootCAKeyBits)
	if err != nil {
		return nil, fmt.Errorf("generate root CA leaf key: %w", err)
	}
	serial, err := newSerialNumber()
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	ski := sha1.Sum(spki)
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{RootCAOrganization}, CommonName: RootCACommonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(rootCAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          append([]byte(nil), ski[:]...),
		AuthorityKeyId:        append([]byte(nil), ski[:]...),
		SignatureAlgorithm:    x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create root CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse generated root CA certificate: %w", err)
	}
	ca := &RootCA{
		Key:     key,
		LeafKey: leafKey,
		Cert:    cert,
		CertDER: append([]byte(nil), der...),
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
	if err := validateRootCA(ca); err != nil {
		return nil, err
	}
	return ca, nil
}

func validateRootCA(ca *RootCA) error {
	if ca == nil || ca.Key == nil || ca.Cert == nil {
		return errors.New("root CA is not initialized")
	}
	if !ca.Cert.IsCA || ca.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("stored certificate is not a certificate-signing CA")
	}
	pub, ok := ca.Cert.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&ca.Key.PublicKey) {
		return errors.New("root CA private key does not match certificate")
	}
	now := time.Now()
	if now.Before(ca.Cert.NotBefore) {
		return fmt.Errorf("root CA certificate is not valid until %s", ca.Cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(ca.Cert.NotAfter) {
		return fmt.Errorf("root CA certificate expired at %s", ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// IssueLeaf creates a normal TLS server certificate for host, signed by the
// project root CA. The returned tls.Certificate can be passed directly to
// crypto/tls.
func (ca *RootCA) IssueLeaf(host string) (*tls.Certificate, error) {
	host = NormalizeHost(host)
	if host == "" {
		return nil, errors.New("empty leaf certificate host")
	}
	if ca == nil || ca.Key == nil || ca.LeafKey == nil || ca.Cert == nil {
		return nil, errors.New("root CA is not initialized")
	}
	serial, err := newSerialNumber()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notAfter := now.Add(leafCertificateTTL)
	if ca.Cert.NotAfter.Before(notAfter) {
		notAfter = ca.Cert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, errors.New("root CA expires before a leaf certificate can be issued")
	}

	commonName := host
	if len(commonName) > 64 {
		commonName = RootCACommonName
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, &ca.LeafKey.PublicKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("issue leaf certificate for %s: %w", host, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse issued leaf certificate for %s: %w", host, err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  ca.LeafKey,
		Leaf:        leaf,
	}, nil
}

func (ca *RootCA) Info() RootCAInfo {
	if ca == nil || ca.Cert == nil {
		return RootCAInfo{}
	}
	return RootCAInfo{
		Subject:           ca.Cert.Subject.String(),
		FingerprintSHA256: ca.FingerprintSHA256(),
		NotBefore:         ca.Cert.NotBefore.UTC(),
		NotAfter:          ca.Cert.NotAfter.UTC(),
	}
}

func (ca *RootCA) FingerprintSHA256() string {
	if ca == nil || len(ca.CertDER) == 0 {
		return ""
	}
	sum := sha256.Sum256(ca.CertDER)
	raw := strings.ToUpper(hex.EncodeToString(sum[:]))
	var out strings.Builder
	out.Grow(len(raw) + len(raw)/2 - 1)
	for i := 0; i < len(raw); i += 2 {
		if i > 0 {
			out.WriteByte(':')
		}
		out.WriteString(raw[i : i+2])
	}
	return out.String()
}

func newSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if serial.Sign() <= 0 {
		serial = big.NewInt(1)
	}
	return serial, nil
}

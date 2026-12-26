package web

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/scriptmitm/scriptmitm/internal/certchain"
	"github.com/scriptmitm/scriptmitm/internal/config"
)

func newTestCAServer(t *testing.T) (*Server, *certchain.RootCA) {
	t.Helper()
	ca, err := certchain.GenerateRootCA()
	if err != nil {
		t.Fatalf("GenerateRootCA: %v", err)
	}
	provider, err := certchain.NewProvider(nil, ca, certchain.ModeRootCA)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	cfg := config.Config{
		AdminUser:     "admin",
		AdminPassword: "test-password",
		SessionSecret: "test-session-secret-0123456789abcdef",
	}
	return &Server{certs: provider, auth: newAuthManager(cfg)}, ca
}

func addTestSession(s *Server, req *http.Request) {
	now := time.Now()
	req.AddCookie(&http.Cookie{
		Name: sessionCookieName,
		Value: s.auth.sign(sessionClaims{
			Subject: s.auth.user,
			Issued:  now.Unix(),
			Expires: now.Add(time.Hour).Unix(),
		}),
	})
}

func TestCertificateEndpointsRequireAuthentication(t *testing.T) {
	s, _ := newTestCAServer(t)
	tests := []struct {
		name    string
		handler http.HandlerFunc
		path    string
	}{
		{name: "certificate", handler: s.handleCACert, path: "/api/ca/cert"},
		{name: "mobileconfig", handler: s.handleCAMobileConfig, path: "/api/ca/mobileconfig"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			rec := httptest.NewRecorder()
			s.auth.require(tt.handler).ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
		})
	}
}

func TestCACertDownload(t *testing.T) {
	s, ca := newTestCAServer(t)
	handler := s.auth.require(http.HandlerFunc(s.handleCACert))

	req := httptest.NewRequest(http.MethodGet, "/api/ca/cert", nil)
	addTestSession(s, req)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/x-x509-ca-cert" {
		t.Fatalf("Content-Type = %q", got)
	}
	if !bytes.Equal(rec.Body.Bytes(), ca.CertDER) {
		t.Fatal("downloaded certificate does not match root CA DER")
	}
	if strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatal("certificate download leaked private key material")
	}

	headReq := httptest.NewRequest(http.MethodHead, "/api/ca/cert", nil)
	addTestSession(s, headReq)
	headRec := httptest.NewRecorder()
	handler.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want %d", headRec.Code, http.StatusOK)
	}
	if headRec.Body.Len() != 0 {
		t.Fatalf("HEAD body length = %d, want 0", headRec.Body.Len())
	}
}

func TestCAMobileConfigDownload(t *testing.T) {
	s, ca := newTestCAServer(t)
	handler := s.auth.require(http.HandlerFunc(s.handleCAMobileConfig))

	req := httptest.NewRequest(http.MethodGet, "/api/ca/mobileconfig", nil)
	addTestSession(s, req)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/x-apple-aspen-config; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	body := rec.Body.Bytes()
	if !strings.Contains(string(body), "com.apple.security.root") {
		t.Fatal("mobileconfig is missing the root certificate payload type")
	}
	if !strings.Contains(string(body), certchain.RootCACommonName) {
		t.Fatal("mobileconfig is missing the root CA display name")
	}
	if strings.Contains(string(body), "PRIVATE KEY") {
		t.Fatal("mobileconfig leaked private key material")
	}
	decoded := mobileConfigCertificateData(t, body)
	if !bytes.Equal(decoded, ca.CertDER) {
		t.Fatal("mobileconfig embedded certificate does not match root CA DER")
	}

	headReq := httptest.NewRequest(http.MethodHead, "/api/ca/mobileconfig", nil)
	addTestSession(s, headReq)
	headRec := httptest.NewRecorder()
	handler.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want %d", headRec.Code, http.StatusOK)
	}
	if headRec.Body.Len() != 0 {
		t.Fatalf("HEAD body length = %d, want 0", headRec.Body.Len())
	}
}

func TestCAMobileConfigHandlesMissingRootCAAndBadMethod(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleCAMobileConfig(rec, httptest.NewRequest(http.MethodGet, "/api/ca/mobileconfig", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing CA status = %d, want %d", rec.Code, http.StatusNotFound)
	}

	s, _ = newTestCAServer(t)
	rec = httptest.NewRecorder()
	s.handleCAMobileConfig(rec, httptest.NewRequest(http.MethodPost, "/api/ca/mobileconfig", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
}

func mobileConfigCertificateData(t *testing.T, body []byte) []byte {
	t.Helper()
	decoder := xml.NewDecoder(bytes.NewReader(body))
	var data strings.Builder
	inData := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("mobileconfig is not valid XML: %v", err)
		}
		switch value := token.(type) {
		case xml.StartElement:
			if value.Name.Local == "data" {
				inData = true
			}
		case xml.CharData:
			if inData {
				data.Write([]byte(value))
			}
		case xml.EndElement:
			if value.Name.Local == "data" {
				inData = false
			}
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(data.String()))
	if err != nil {
		t.Fatalf("decode embedded certificate: %v", err)
	}
	return decoded
}

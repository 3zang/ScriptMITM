package web

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"

	"github.com/scriptmitm/scriptmitm/internal/certchain"
)

func (s *Server) rootCA() *certchain.RootCA {
	if s == nil || s.certs == nil {
		return nil
	}
	return s.certs.RootCA()
}

func (s *Server) handleCACert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ca := s.rootCA()
	if ca == nil || len(ca.CertDER) == 0 {
		writeAPIError(w, http.StatusNotFound, "Root CA 未启用")
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="scriptmitm-rootca.cer"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(ca.CertDER)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(ca.CertDER)
	}
}

func (s *Server) handleCAMobileConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ca := s.rootCA()
	if ca == nil || len(ca.CertDER) == 0 {
		writeAPIError(w, http.StatusNotFound, "Root CA 未启用")
		return
	}
	payload := buildRootCAMobileConfig(ca)
	w.Header().Set("Content-Type", "application/x-apple-aspen-config; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="scriptmitm-rootca.mobileconfig"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

func buildRootCAMobileConfig(ca *certchain.RootCA) []byte {
	displayName := certchain.RootCACommonName
	if ca != nil && ca.Cert != nil && strings.TrimSpace(ca.Cert.Subject.CommonName) != "" {
		displayName = strings.TrimSpace(ca.Cert.Subject.CommonName)
	}
	fingerprint := ""
	if ca != nil {
		fingerprint = strings.ReplaceAll(ca.FingerprintSHA256(), ":", "")
	}
	if len(fingerprint) > 16 {
		fingerprint = fingerprint[:16]
	}
	if fingerprint == "" {
		fingerprint = "default"
	}
	identifier := "com.scriptmitm.rootca." + strings.ToLower(fingerprint)
	profileUUID := stablePayloadUUID("scriptmitm-rootca-profile:" + fingerprint)
	certUUID := stablePayloadUUID("scriptmitm-rootca-certificate:" + fingerprint)
	displayNameXML := html.EscapeString(displayName)
	certificateBase64 := base64.StdEncoding.EncodeToString(ca.CertDER)

	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>scriptmitm-rootca.cer</string>
      <key>PayloadContent</key>
      <data>%s</data>
      <key>PayloadDescription</key>
      <string>ScriptMitm Root CA certificate</string>
      <key>PayloadDisplayName</key>
      <string>%s</string>
      <key>PayloadIdentifier</key>
      <string>%s.certificate</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>%s</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>安装并在“证书信任设置”中开启完全信任后，ScriptMitm 可解密普通 HTTPS 流量。证书固定、QUIC/HTTP3 和部分系统流量仍可能无法解密。</string>
  <key>PayloadDisplayName</key>
  <string>%s</string>
  <key>PayloadIdentifier</key>
  <string>%s</string>
  <key>PayloadOrganization</key>
  <string>ScriptMitm</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>%s</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`, certificateBase64, displayNameXML, identifier, certUUID, displayNameXML, identifier, profileUUID))
}

func stablePayloadUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	buf := append([]byte(nil), sum[:16]...)
	buf[6] = (buf[6] & 0x0f) | 0x50
	buf[8] = (buf[8] & 0x3f) | 0x80
	hexValue := strings.ToUpper(hex.EncodeToString(buf))
	return hexValue[0:8] + "-" + hexValue[8:12] + "-" + hexValue[12:16] + "-" + hexValue[16:20] + "-" + hexValue[20:32]
}

package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/scriptmitm/scriptmitm/internal/config"
)

const (
	sessionCookieName = "scriptmitm_session"
	sessionTTL        = 12 * time.Hour
)

type sessionClaims struct {
	Subject string `json:"sub"`
	Issued  int64  `json:"iat"`
	Expires int64  `json:"exp"`
}

type authManager struct {
	user     string
	password string
	secret   []byte
	secure   bool
}

func newAuthManager(cfg config.Config) *authManager {
	return &authManager{
		user:     cfg.AdminUser,
		password: cfg.AdminPassword,
		secret:   []byte(cfg.SessionSecret),
		secure:   cfg.CookieSecure,
	}
}

func (a *authManager) authenticated(r *http.Request) bool {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	claims, ok := a.verify(cookie.Value)
	if !ok {
		return false
	}
	return claims.Expires > time.Now().Unix() && claims.Subject == a.user
}

func (a *authManager) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !sameOriginRequest(r) {
		writeAPIError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var payload struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid login payload")
		return
	}
	userOK := constantTimeEqual(payload.Username, a.user)
	passwordOK := constantTimeEqual(payload.Password, a.password)
	if !userOK || !passwordOK {
		time.Sleep(150 * time.Millisecond)
		writeAPIError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	now := time.Now()
	token := a.sign(sessionClaims{
		Subject: a.user,
		Issued:  now.Unix(),
		Expires: now.Add(sessionTTL).Unix(),
	})
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
		Expires:  now.Add(sessionTTL),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"user":          a.user,
	})
}

func (a *authManager) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *authManager) session(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !a.authenticated(r) {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"user":          a.user,
	})
}

func (a *authManager) require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.authenticated(r) {
			writeAPIError(w, http.StatusUnauthorized, "请先登录")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOriginRequest(r) {
			writeAPIError(w, http.StatusForbidden, "cross-origin request rejected")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *authManager) sign(claims sessionClaims) string {
	payload, _ := json.Marshal(claims)
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.secret)
	_, _ = mac.Write([]byte(encoded))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + signature
}

func (a *authManager) verify(token string) (sessionClaims, bool) {
	var claims sessionClaims
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return claims, false
	}
	mac := hmac.New(sha256.New, a.secret)
	_, _ = mac.Write([]byte(parts[0]))
	expected := mac.Sum(nil)
	actual, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || subtle.ConstantTimeCompare(expected, actual) != 1 {
		return claims, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return claims, false
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, false
	}
	return claims, true
}

func constantTimeEqual(a, b string) bool {
	left := sha256.Sum256([]byte(a))
	right := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(left[:], right[:]) == 1
}

func sameOriginRequest(r *http.Request) bool {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		origin = strings.TrimSuffix(origin, "/")
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if origin != scheme+"://"+r.Host {
			return false
		}
	}
	if site := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); site == "cross-site" {
		return false
	}
	return true
}

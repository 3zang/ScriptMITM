package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/scriptmitm/scriptmitm/internal/flow"
	"github.com/scriptmitm/scriptmitm/internal/rules"
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		return sameOriginRequest(r)
	},
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	certMode := ""
	if s.certs != nil {
		certMode = s.certs.Mode()
	}
	caSubject := ""
	caFingerprint := ""
	var caNotBefore any
	var caNotAfter any
	if ca := s.rootCA(); ca != nil {
		info := ca.Info()
		caSubject = info.Subject
		caFingerprint = info.FingerprintSHA256
		caNotBefore = info.NotBefore
		caNotAfter = info.NotAfter
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":         s.cfg.Version,
		"uptimeSeconds":   int(time.Since(s.started).Seconds()),
		"startedAt":       s.started.UTC(),
		"flowCount":       s.store.Count(),
		"ruleCount":       s.rules.Count(),
		"deviceCount":     len(s.store.Devices()),
		"wsClients":       s.hub.Count(),
		"adminUser":       s.cfg.AdminUser,
		"certMode":        certMode,
		"caSubject":       caSubject,
		"caFingerprint":   caFingerprint,
		"caNotBefore":     caNotBefore,
		"caNotAfter":      caNotAfter,
		"settings":        s.settings.Get(),
		"maxBodyBytes":    s.cfg.MaxBodyBytes,
		"maxDecompressed": s.cfg.MaxDecompressedBytes,
		"network": map[string]any{
			"containerIp":          s.cfg.ContainerIP,
			"lanIface":             s.cfg.LANIface,
			"lanSubnet":            s.cfg.LANSubnet,
			"gatewayIp":            s.cfg.GatewayIP,
			"interceptClients":     s.cfg.InterceptClients,
			"nftables":             s.cfg.EnableNftables,
			"strictNetworkSetup":   s.cfg.StrictNetworkSetup,
			"passthroughOnFailure": s.cfg.PassthroughOnFailure,
			"webListen":            s.cfg.WebListen,
			"httpListen":           s.cfg.HTTPListen,
			"httpsListen":          s.cfg.HTTPSListen,
		},
	})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.settings.Get())
	case http.MethodPut, http.MethodPost:
		var payload struct {
			InferDomain *bool `json:"inferDomain"`
		}
		if err := decodeJSON(r, &payload, 16*1024); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		if payload.InferDomain == nil {
			writeAPIError(w, http.StatusBadRequest, "inferDomain 不能为空")
			return
		}
		previous := s.settings.Get()
		updated, err := s.settings.SetInferDomain(*payload.InferDomain)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "保存设置失败: "+err.Error())
			return
		}
		if updated != previous {
			s.hub.Broadcast("settings_changed", updated)
		}
		writeJSON(w, http.StatusOK, updated)
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		query := r.URL.Query()
		limit := parseIntDefault(query.Get("limit"), 100)
		offset := parseIntDefault(query.Get("offset"), 0)
		items, total := s.store.List(flow.Filter{
			Limit:  limit,
			Offset: offset,
			Query:  query.Get("q"),
			Host:   query.Get("host"),
			Method: query.Get("method"),
			Status: query.Get("status"),
			Client: query.Get("client"),
			RuleID: query.Get("ruleId"),
		})
		if limit <= 0 {
			limit = 100
		}
		if limit > 1000 {
			limit = 1000
		}
		if offset < 0 {
			offset = 0
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"items":  items,
			"total":  total,
			"limit":  limit,
			"offset": offset,
		})
	case http.MethodDelete:
		if err := s.store.Clear(); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "清空记录失败: "+err.Error())
			return
		}
		s.hub.Broadcast("flows_cleared", map[string]any{"at": time.Now().UTC()})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleFlowByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/flows/")
	id = strings.TrimSpace(id)
	if id == "" || strings.Contains(id, "/") {
		writeAPIError(w, http.StatusNotFound, "flow not found")
		return
	}
	item, ok := s.store.Get(id)
	if !ok {
		writeAPIError(w, http.StatusNotFound, "flow not found")
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": s.store.Devices()})
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"items": s.rules.List()})
	case http.MethodPost:
		var rule rules.Rule
		if err := decodeJSON(r, &rule, 512*1024); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		rule.ID = ""
		created, err := s.rules.Upsert(rule)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.hub.Broadcast("rules_changed", map[string]any{"action": "created", "id": created.ID})
		writeJSON(w, http.StatusCreated, created)
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleRuleByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/rules/"))
	if id == "" || strings.Contains(id, "/") {
		writeAPIError(w, http.StatusNotFound, "rule not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		rule, ok := s.rules.Get(id)
		if !ok {
			writeAPIError(w, http.StatusNotFound, "rule not found")
			return
		}
		writeJSON(w, http.StatusOK, rule)
	case http.MethodPut:
		if _, ok := s.rules.Get(id); !ok {
			writeAPIError(w, http.StatusNotFound, "rule not found")
			return
		}
		var rule rules.Rule
		if err := decodeJSON(r, &rule, 512*1024); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		rule.ID = id
		updated, err := s.rules.Upsert(rule)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.hub.Broadcast("rules_changed", map[string]any{"action": "updated", "id": updated.ID})
		writeJSON(w, http.StatusOK, updated)
	case http.MethodDelete:
		deleted, err := s.rules.Delete(id)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "删除规则失败: "+err.Error())
			return
		}
		if !deleted {
			writeAPIError(w, http.StatusNotFound, "rule not found")
			return
		}
		s.hub.Broadcast("rules_changed", map[string]any{"action": "deleted", "id": id})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

type ruleTestPayload struct {
	Rule     rules.Rule      `json:"rule"`
	Phase    string          `json:"phase"`
	Request  testRequestDTO  `json:"request"`
	Response testResponseDTO `json:"response"`
}

type testRequestDTO struct {
	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Scheme   string            `json:"scheme"`
	Host     string            `json:"host"`
	Port     int               `json:"port"`
	Path     string            `json:"path"`
	Query    string            `json:"query"`
	ClientIP string            `json:"clientIp"`
	Headers  map[string]string `json:"headers"`
	Body     string            `json:"body"`
}

type testResponseDTO struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

func (s *Server) handleRuleTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var payload ruleTestPayload
	if err := decodeJSON(r, &payload, 1024*1024); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if payload.Phase == "" {
		payload.Phase = "request"
	}
	req := &rules.RequestInput{
		FlowID: "test-flow", ClientIP: payload.Request.ClientIP,
		Scheme: payload.Request.Scheme, Method: payload.Request.Method,
		URL: payload.Request.URL, Host: payload.Request.Host, Port: payload.Request.Port,
		Path: payload.Request.Path, Query: payload.Request.Query,
		Headers: headerFromMap(payload.Request.Headers),
		Body:    []byte(payload.Request.Body),
	}
	resp := &rules.ResponseInput{
		Status:  payload.Response.Status,
		Headers: headerFromMap(payload.Response.Headers),
		Body:    []byte(payload.Response.Body),
	}
	if resp.Status == 0 {
		resp.Status = http.StatusOK
	}
	result := s.engine.TestRule(r.Context(), payload.Rule, payload.Phase, req, resp)
	writeJSON(w, http.StatusOK, result)
}

func headerFromMap(values map[string]string) http.Header {
	out := make(http.Header, len(values))
	for key, value := range values {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		out.Set(key, value)
	}
	return out
}

func decodeJSON(r *http.Request, target any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return errors.New("读取请求体失败: " + err.Error())
	}
	if int64(len(body)) > maxBytes {
		return errors.New("请求体过大")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(target); err != nil {
		return errors.New("JSON 格式错误: " + err.Error())
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	payload, err := json.Marshal(value)
	if err != nil {
		http.Error(w, `{"error":"encode response failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func writeAPIError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": message})
}

func parseIntDefault(value string, fallback int) int {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return n
}

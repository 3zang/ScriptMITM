package rules

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dop251/goja"
	"github.com/scriptmitm/scriptmitm/internal/flow"
)

const (
	ActionContinue = "continue"
	ActionRespond  = "respond"
)

type RequestInput struct {
	FlowID        string
	ClientIP      string
	Scheme        string
	Protocol      string
	Method        string
	URL           string
	Host          string
	Port          int
	Path          string
	Query         string
	Headers       http.Header
	Body          []byte
	BodyTruncated bool
	BodyModified  bool
}

type ResponseInput struct {
	Status        int
	Headers       http.Header
	Body          []byte
	BodyTruncated bool
	BodyModified  bool
}

type RequestResult struct {
	Action  string
	Status  int
	Headers http.Header
	Body    []byte
	Hits    []flow.RuleHit
}

type ResponseResult struct {
	Hits []flow.RuleHit
}

type Engine struct {
	store          *Store
	defaultTimeout time.Duration
	maxTimeout     time.Duration
	programs       sync.Map
}

func NewEngine(store *Store, defaultTimeout, maxTimeout time.Duration) *Engine {
	return &Engine{store: store, defaultTimeout: defaultTimeout, maxTimeout: maxTimeout}
}

func (e *Engine) ValidateScript(script string) error {
	if strings.TrimSpace(script) == "" {
		return fmt.Errorf("脚本不能为空")
	}
	if len(script) > MaxScriptBytes {
		return fmt.Errorf("脚本过大（最多 %d 字节）", MaxScriptBytes)
	}
	_, err := goja.Compile("validate.js", script, false)
	return err
}

func (e *Engine) ApplyRequest(ctx context.Context, in *RequestInput) RequestResult {
	result := RequestResult{Action: ActionContinue, Headers: in.Headers, Body: in.Body}
	if in.Headers == nil {
		in.Headers = make(http.Header)
	}
	for _, rule := range e.store.Enabled() {
		if ctx.Err() != nil {
			break
		}
		if !matchRule(rule, in.Host, in.Method, in.Path, in.ClientIP) {
			continue
		}
		exec := e.execute(ctx, rule, "request", in, nil)
		hit := flow.RuleHit{
			RuleID: rule.ID, RuleName: rule.Name, Phase: "request",
			Action: exec.action, DurationMs: float64(exec.duration.Microseconds()) / 1000,
			Error: exec.errText, Logs: exec.logs,
		}
		result.Hits = append(result.Hits, hit)
		if exec.action == ActionRespond {
			result.Action = ActionRespond
			result.Status = exec.response.Status
			result.Headers = exec.response.Headers
			result.Body = exec.response.Body
			return result
		}
		if exec.stop {
			break
		}
	}
	result.Headers = in.Headers
	result.Body = in.Body
	return result
}

func (e *Engine) ApplyResponse(ctx context.Context, req *RequestInput, resp *ResponseInput) ResponseResult {
	var result ResponseResult
	if resp.Headers == nil {
		resp.Headers = make(http.Header)
	}
	for _, rule := range e.store.Enabled() {
		if ctx.Err() != nil {
			break
		}
		if !matchRule(rule, req.Host, req.Method, req.Path, req.ClientIP) {
			continue
		}
		exec := e.execute(ctx, rule, "response", req, resp)
		hit := flow.RuleHit{
			RuleID: rule.ID, RuleName: rule.Name, Phase: "response",
			Action: exec.action, DurationMs: float64(exec.duration.Microseconds()) / 1000,
			Error: exec.errText, Logs: exec.logs,
		}
		result.Hits = append(result.Hits, hit)
		if exec.action == ActionRespond {
			resp.Status = exec.response.Status
			resp.Headers = exec.response.Headers
			resp.Body = append([]byte(nil), exec.response.Body...)
			resp.BodyModified = true
			resp.BodyTruncated = false
		}
		if exec.stop {
			break
		}
	}
	return result
}

func matchRule(rule Rule, host, method, path, clientIP string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if rule.Match.Host != "" && !matchHost(rule.Match.Host, host) {
		return false
	}
	if rule.Match.HostRegex != "" {
		re, err := regexp.Compile(rule.Match.HostRegex)
		if err != nil || !re.MatchString(host) {
			return false
		}
	}
	if len(rule.Match.Methods) > 0 {
		matched := false
		for _, candidate := range rule.Match.Methods {
			if strings.EqualFold(candidate, method) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if rule.Match.PathRegex != "" {
		re, err := regexp.Compile(rule.Match.PathRegex)
		if err != nil || !re.MatchString(path) {
			return false
		}
	}
	if len(rule.Match.ClientCIDRs) > 0 {
		ip := net.ParseIP(clientIP)
		if ip == nil {
			return false
		}
		matched := false
		for _, value := range rule.Match.ClientCIDRs {
			if value == "" {
				continue
			}
			if single := net.ParseIP(value); single != nil {
				if single.Equal(ip) {
					matched = true
					break
				}
				continue
			}
			_, network, err := net.ParseCIDR(value)
			if err == nil && network.Contains(ip) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func matchHost(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == "" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return host == pattern
}

func (e *Engine) programFor(rule Rule) (*goja.Program, error) {
	sum := sha256.Sum256([]byte(rule.Script))
	key := hex.EncodeToString(sum[:])
	if cached, ok := e.programs.Load(key); ok {
		return cached.(*goja.Program), nil
	}
	program, err := goja.Compile("rule-"+rule.ID+".js", rule.Script, false)
	if err != nil {
		return nil, err
	}
	e.programs.Store(key, program)
	return program, nil
}

type TestResult struct {
	Matched         bool        `json:"matched"`
	Phase           string      `json:"phase"`
	Action          string      `json:"action"`
	RequestHeaders  http.Header `json:"requestHeaders,omitempty"`
	RequestBody     []byte      `json:"requestBody,omitempty"`
	Status          int         `json:"status,omitempty"`
	ResponseHeaders http.Header `json:"responseHeaders,omitempty"`
	ResponseBody    []byte      `json:"responseBody,omitempty"`
	Logs            []string    `json:"logs,omitempty"`
	Error           string      `json:"error,omitempty"`
	DurationMs      float64     `json:"durationMs"`
}

// TestRule runs a draft rule against synthetic input without changing the store.
func (e *Engine) TestRule(ctx context.Context, rule Rule, phase string, req *RequestInput, resp *ResponseInput) TestResult {
	rule.Normalize()
	result := TestResult{Phase: phase, Action: ActionContinue}
	if err := rule.Validate(e.defaultTimeout, e.maxTimeout); err != nil {
		result.Action = "error"
		result.Error = err.Error()
		return result
	}
	if phase != "request" && phase != "response" {
		result.Action = "error"
		result.Error = "phase 必须是 request 或 response"
		return result
	}
	if req == nil {
		req = &RequestInput{}
	}
	reqCopy := *req
	reqCopy.Headers = cloneHeaderMap(req.Headers)
	reqCopy.Body = append([]byte(nil), req.Body...)
	if reqCopy.Method == "" {
		reqCopy.Method = http.MethodGet
	}
	if reqCopy.Scheme == "" {
		reqCopy.Scheme = "https"
	}
	if reqCopy.Host == "" {
		reqCopy.Host = "example.com"
	}
	if reqCopy.Port == 0 {
		if reqCopy.Scheme == "https" {
			reqCopy.Port = 443
		} else {
			reqCopy.Port = 80
		}
	}
	if reqCopy.Path == "" {
		reqCopy.Path = "/"
	}
	if reqCopy.URL == "" {
		reqCopy.URL = reqCopy.Scheme + "://" + reqCopy.Host + reqCopy.Path
		if reqCopy.Query != "" {
			reqCopy.URL += "?" + reqCopy.Query
		}
	}
	if reqCopy.ClientIP == "" {
		reqCopy.ClientIP = "192.168.0.60"
	}
	if !matchRule(rule, reqCopy.Host, reqCopy.Method, reqCopy.Path, reqCopy.ClientIP) {
		result.RequestHeaders = cloneHeaderMap(reqCopy.Headers)
		result.RequestBody = append([]byte(nil), reqCopy.Body...)
		if resp != nil {
			result.Status = resp.Status
			result.ResponseHeaders = cloneHeaderMap(resp.Headers)
			result.ResponseBody = append([]byte(nil), resp.Body...)
		}
		return result
	}
	result.Matched = true
	var respCopy *ResponseInput
	if resp != nil {
		value := *resp
		value.Headers = cloneHeaderMap(resp.Headers)
		value.Body = append([]byte(nil), resp.Body...)
		respCopy = &value
	}
	exec := e.execute(ctx, rule, phase, &reqCopy, respCopy)
	result.Action = exec.action
	result.Logs = append([]string(nil), exec.logs...)
	result.Error = exec.errText
	result.DurationMs = float64(exec.duration.Microseconds()) / 1000
	result.RequestHeaders = cloneHeaderMap(reqCopy.Headers)
	result.RequestBody = append([]byte(nil), reqCopy.Body...)
	if exec.action == ActionRespond {
		result.Status = exec.response.Status
		result.ResponseHeaders = cloneHeaderMap(exec.response.Headers)
		result.ResponseBody = append([]byte(nil), exec.response.Body...)
	} else if respCopy != nil {
		result.Status = respCopy.Status
		result.ResponseHeaders = cloneHeaderMap(respCopy.Headers)
		result.ResponseBody = append([]byte(nil), respCopy.Body...)
	}
	return result
}

func cloneHeaderMap(in http.Header) http.Header {
	if in == nil {
		return make(http.Header)
	}
	out := make(http.Header, len(in))
	for key, values := range in {
		out[key] = append([]string(nil), values...)
	}
	return out
}

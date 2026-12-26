package flow

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TLSInfo struct {
	ServerName       string   `json:"serverName,omitempty"`
	Version          string   `json:"version,omitempty"`
	CipherSuite      string   `json:"cipherSuite,omitempty"`
	ALPN             string   `json:"alpn,omitempty"`
	OriginCerts      int      `json:"originCerts,omitempty"`
	OriginCommonName string   `json:"originCommonName,omitempty"`
	OriginDNSNames   []string `json:"originDnsNames,omitempty"`
}

type RuleHit struct {
	RuleID     string   `json:"ruleId"`
	RuleName   string   `json:"ruleName"`
	Phase      string   `json:"phase"`
	Action     string   `json:"action"`
	DurationMs float64  `json:"durationMs"`
	Error      string   `json:"error,omitempty"`
	Logs       []string `json:"logs,omitempty"`
}

type Flow struct {
	ID                    string      `json:"id"`
	Timestamp             time.Time   `json:"timestamp"`
	ClientIP              string      `json:"clientIp"`
	ClientPort            int         `json:"clientPort,omitempty"`
	Scheme                string      `json:"scheme"`
	Protocol              string      `json:"protocol,omitempty"`
	Method                string      `json:"method"`
	Host                  string      `json:"host"`
	Port                  int         `json:"port,omitempty"`
	Path                  string      `json:"path"`
	URL                   string      `json:"url"`
	Status                int         `json:"status"`
	DurationMs            float64     `json:"durationMs"`
	RequestHeaders        http.Header `json:"requestHeaders,omitempty"`
	RequestBody           []byte      `json:"requestBody,omitempty"`
	RequestBodySize       int64       `json:"requestBodySize,omitempty"`
	RequestBodyTruncated  bool        `json:"requestBodyTruncated,omitempty"`
	ResponseHeaders       http.Header `json:"responseHeaders,omitempty"`
	ResponseBody          []byte      `json:"responseBody,omitempty"`
	ResponseBodySize      int64       `json:"responseBodySize,omitempty"`
	ResponseBodyTruncated bool        `json:"responseBodyTruncated,omitempty"`
	RuleHits              []RuleHit   `json:"ruleHits,omitempty"`
	TLS                   TLSInfo     `json:"tls,omitempty"`
	Error                 string      `json:"error,omitempty"`
	Intercepted           bool        `json:"intercepted"`
	Passthrough           bool        `json:"passthrough,omitempty"`
	ShortCircuited        bool        `json:"shortCircuited,omitempty"`
	ContentType           string      `json:"contentType,omitempty"`
}

type Summary struct {
	ID             string    `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	ClientIP       string    `json:"clientIp"`
	Scheme         string    `json:"scheme"`
	Protocol       string    `json:"protocol,omitempty"`
	Method         string    `json:"method"`
	Host           string    `json:"host"`
	Port           int       `json:"port,omitempty"`
	Path           string    `json:"path"`
	URL            string    `json:"url"`
	Status         int       `json:"status"`
	DurationMs     float64   `json:"durationMs"`
	RuleHits       []RuleHit `json:"ruleHits,omitempty"`
	TLS            TLSInfo   `json:"tls,omitempty"`
	Error          string    `json:"error,omitempty"`
	Intercepted    bool      `json:"intercepted"`
	Passthrough    bool      `json:"passthrough,omitempty"`
	ShortCircuited bool      `json:"shortCircuited,omitempty"`
	ContentType    string    `json:"contentType,omitempty"`
}

func (f *Flow) Summary() Summary {
	return Summary{
		ID: f.ID, Timestamp: f.Timestamp, ClientIP: f.ClientIP, Scheme: f.Scheme,
		Protocol: f.Protocol, Method: f.Method, Host: f.Host, Port: f.Port,
		Path: f.Path, URL: f.URL, Status: f.Status, DurationMs: f.DurationMs,
		RuleHits: cloneHits(f.RuleHits), TLS: cloneTLSInfo(f.TLS), Error: f.Error,
		Intercepted: f.Intercepted, Passthrough: f.Passthrough,
		ShortCircuited: f.ShortCircuited, ContentType: f.ContentType,
	}
}

func (f *Flow) Clone() *Flow {
	if f == nil {
		return nil
	}
	out := *f
	out.RequestHeaders = cloneHeader(f.RequestHeaders)
	out.ResponseHeaders = cloneHeader(f.ResponseHeaders)
	out.RequestBody = append([]byte(nil), f.RequestBody...)
	out.ResponseBody = append([]byte(nil), f.ResponseBody...)
	out.RuleHits = cloneHits(f.RuleHits)
	out.TLS = cloneTLSInfo(f.TLS)
	return &out
}

func cloneTLSInfo(in TLSInfo) TLSInfo {
	out := in
	out.OriginDNSNames = append([]string(nil), in.OriginDNSNames...)
	return out
}

func cloneHeader(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	for k, values := range h {
		out[k] = append([]string(nil), values...)
	}
	return out
}

func cloneHits(in []RuleHit) []RuleHit {
	if len(in) == 0 {
		return nil
	}
	out := make([]RuleHit, len(in))
	for i, hit := range in {
		out[i] = hit
		out[i].Logs = append([]string(nil), hit.Logs...)
	}
	return out
}

func RedactHeaders(h http.Header, sensitive []string) http.Header {
	out := cloneHeader(h)
	if out == nil {
		return nil
	}
	for key := range out {
		for _, item := range sensitive {
			if strings.EqualFold(key, item) {
				for i := range out[key] {
					out[key][i] = "[REDACTED]"
				}
				break
			}
		}
	}
	return out
}

type Filter struct {
	Limit  int
	Offset int
	Query  string
	Host   string
	Method string
	Status string
	Client string
	RuleID string
}

type Store struct {
	mu    sync.RWMutex
	flows []*Flow // newest first
	byID  map[string]*Flow
	limit int
	path  string
}

func NewStore(dataDir string, limit int) (*Store, error) {
	if limit <= 0 {
		limit = 5000
	}
	s := &Store{
		byID:  make(map[string]*Flow),
		limit: limit,
		path:  dataDir + string(os.PathSeparator) + "flows.jsonl",
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	file, err := os.Open(s.path)
	if errorsIsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 64*1024)
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			var f Flow
			if err := json.Unmarshal(line, &f); err == nil && f.ID != "" {
				clone := f.Clone()
				if _, exists := s.byID[f.ID]; !exists {
					s.flows = append(s.flows, clone)
				}
				s.byID[f.ID] = clone
			}
		}
		if readErr != nil {
			break
		}
	}
	sort.SliceStable(s.flows, func(i, j int) bool {
		return s.flows[i].Timestamp.After(s.flows[j].Timestamp)
	})
	if len(s.flows) > s.limit {
		for _, f := range s.flows[s.limit:] {
			delete(s.byID, f.ID)
		}
		s.flows = s.flows[:s.limit]
	}
	return nil
}

func (s *Store) Add(f *Flow) {
	if f == nil || f.ID == "" {
		return
	}
	clone := f.Clone()
	s.mu.Lock()
	if _, exists := s.byID[f.ID]; !exists {
		s.flows = append([]*Flow{clone}, s.flows...)
	}
	s.byID[f.ID] = clone
	if len(s.flows) > s.limit {
		for _, old := range s.flows[s.limit:] {
			delete(s.byID, old.ID)
		}
		s.flows = s.flows[:s.limit]
	}
	s.mu.Unlock()
}

func (s *Store) Save(f *Flow) error {
	if f == nil || f.ID == "" {
		return fmt.Errorf("invalid flow")
	}
	clone := f.Clone()
	s.mu.Lock()
	if _, exists := s.byID[f.ID]; !exists {
		s.flows = append([]*Flow{clone}, s.flows...)
	} else {
		for i, existing := range s.flows {
			if existing.ID == f.ID {
				s.flows[i] = clone
				break
			}
		}
	}
	s.byID[f.ID] = clone
	if len(s.flows) > s.limit {
		for _, old := range s.flows[s.limit:] {
			delete(s.byID, old.ID)
		}
		s.flows = s.flows[:s.limit]
	}
	s.mu.Unlock()

	data, err := json.Marshal(clone)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(append(data, '\n')); err != nil {
		return err
	}
	return nil
}

func (s *Store) Get(id string) (*Flow, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.byID[id]
	if !ok {
		return nil, false
	}
	return f.Clone(), true
}

func (s *Store) List(filter Filter) ([]Summary, int) {
	if filter.Limit <= 0 {
		filter.Limit = 200
	}
	if filter.Limit > 1000 {
		filter.Limit = 1000
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	query := strings.ToLower(strings.TrimSpace(filter.Query))
	host := strings.ToLower(strings.TrimSpace(filter.Host))
	client := strings.TrimSpace(filter.Client)
	method := strings.ToUpper(strings.TrimSpace(filter.Method))
	status := strings.ToLower(strings.TrimSpace(filter.Status))
	ruleID := strings.TrimSpace(filter.RuleID)

	s.mu.RLock()
	defer s.mu.RUnlock()
	matched := make([]Summary, 0, min(filter.Limit, len(s.flows)))
	total := 0
	for _, f := range s.flows {
		if !matchesFilter(f, query, host, client, method, status, ruleID) {
			continue
		}
		total++
		if total > filter.Offset && len(matched) < filter.Limit {
			matched = append(matched, f.Summary())
		}
	}
	return matched, total
}

func matchesFilter(f *Flow, query, host, client, method, status, ruleID string) bool {
	if host != "" && !strings.Contains(strings.ToLower(f.Host), host) &&
		!strings.Contains(strings.ToLower(f.TLS.OriginCommonName), host) &&
		!tlsInfoMatchesHost(f.TLS, host) {
		return false
	}
	if client != "" && !strings.Contains(f.ClientIP, client) {
		return false
	}
	if method != "" && !strings.EqualFold(f.Method, method) {
		return false
	}
	if status != "" {
		value := strconv.Itoa(f.Status)
		if strings.HasSuffix(status, "xx") && len(status) == 3 {
			if !strings.HasPrefix(value, status[:1]) {
				return false
			}
		} else if value != status {
			return false
		}
	}
	if ruleID != "" {
		matched := false
		for _, hit := range f.RuleHits {
			if hit.RuleID == ruleID {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if query != "" {
		haystack := strings.ToLower(strings.Join([]string{
			f.Host, f.Path, f.URL, f.Method, f.ClientIP, strconv.Itoa(f.Status), f.Error,
			f.TLS.OriginCommonName, strings.Join(f.TLS.OriginDNSNames, " "),
		}, " "))
		if !strings.Contains(haystack, query) {
			return false
		}
	}
	return true
}

func tlsInfoMatchesHost(info TLSInfo, host string) bool {
	for _, name := range info.OriginDNSNames {
		if strings.Contains(strings.ToLower(name), host) {
			return true
		}
	}
	return false
}

func (s *Store) Clear() error {
	s.mu.Lock()
	s.flows = nil
	s.byID = make(map[string]*Flow)
	s.mu.Unlock()
	if err := os.WriteFile(s.path, nil, 0o600); err != nil && !errorsIsNotExist(err) {
		return err
	}
	return nil
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.flows)
}

type Device struct {
	ClientIP    string    `json:"clientIp"`
	Requests    int       `json:"requests"`
	Errors      int       `json:"errors"`
	LastSeen    time.Time `json:"lastSeen"`
	Hosts       []string  `json:"hosts"`
	UserAgents  []string  `json:"userAgents,omitempty"`
	Intercepted int       `json:"intercepted"`
	Passthrough int       `json:"passthrough"`
}

func (s *Store) Devices() []Device {
	s.mu.RLock()
	defer s.mu.RUnlock()
	devices := make(map[string]*Device)
	hostSets := make(map[string]map[string]struct{})
	uaSets := make(map[string]map[string]struct{})
	for _, f := range s.flows {
		if f.ClientIP == "" {
			continue
		}
		d, ok := devices[f.ClientIP]
		if !ok {
			d = &Device{ClientIP: f.ClientIP}
			devices[f.ClientIP] = d
			hostSets[f.ClientIP] = make(map[string]struct{})
			uaSets[f.ClientIP] = make(map[string]struct{})
		}
		d.Requests++
		if f.Error != "" {
			d.Errors++
		}
		if f.Intercepted {
			d.Intercepted++
		}
		if f.Passthrough {
			d.Passthrough++
		}
		if f.Timestamp.After(d.LastSeen) {
			d.LastSeen = f.Timestamp
		}
		if f.Host != "" && len(hostSets[f.ClientIP]) < 20 {
			hostSets[f.ClientIP][f.Host] = struct{}{}
		}
		if ua := f.RequestHeaders.Get("User-Agent"); ua != "" && len(uaSets[f.ClientIP]) < 10 {
			uaSets[f.ClientIP][ua] = struct{}{}
		}
	}
	out := make([]Device, 0, len(devices))
	for ip, d := range devices {
		for host := range hostSets[ip] {
			d.Hosts = append(d.Hosts, host)
		}
		for ua := range uaSets[ip] {
			d.UserAgents = append(d.UserAgents, ua)
		}
		sort.Strings(d.Hosts)
		sort.Strings(d.UserAgents)
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

func errorsIsNotExist(err error) bool {
	return err != nil && os.IsNotExist(err)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

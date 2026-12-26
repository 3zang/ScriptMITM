package rules

import (
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/dop251/goja"
)

const (
	DefaultPriority   = 100
	MaxScriptBytes    = 256 * 1024
	MaxRuleNameLength = 120
)

type Match struct {
	Host        string   `json:"host,omitempty"`
	HostRegex   string   `json:"hostRegex,omitempty"`
	Methods     []string `json:"methods,omitempty"`
	PathRegex   string   `json:"pathRegex,omitempty"`
	ClientCIDRs []string `json:"clientCidrs,omitempty"`
}

type Rule struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Enabled   bool      `json:"enabled"`
	Priority  int       `json:"priority"`
	Match     Match     `json:"match"`
	TimeoutMs int       `json:"timeoutMs"`
	Script    string    `json:"script"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func (r *Rule) Normalize() {
	r.ID = strings.TrimSpace(r.ID)
	r.Name = strings.TrimSpace(r.Name)
	r.Match.Host = strings.ToLower(strings.TrimSpace(r.Match.Host))
	r.Match.HostRegex = strings.TrimSpace(r.Match.HostRegex)
	r.Match.PathRegex = strings.TrimSpace(r.Match.PathRegex)
	if r.Name == "" {
		r.Name = "未命名规则"
	}
	if r.Priority == 0 {
		r.Priority = DefaultPriority
	}
	for i, method := range r.Match.Methods {
		r.Match.Methods[i] = strings.ToUpper(strings.TrimSpace(method))
	}
	for i, cidr := range r.Match.ClientCIDRs {
		r.Match.ClientCIDRs[i] = strings.TrimSpace(cidr)
	}
}

func (r Rule) Validate(defaultTimeout, maxTimeout time.Duration) error {
	if len(r.Name) > MaxRuleNameLength {
		return fmt.Errorf("规则名称过长（最多 %d 个字符）", MaxRuleNameLength)
	}
	if len(r.Script) == 0 {
		return fmt.Errorf("脚本不能为空")
	}
	if len(r.Script) > MaxScriptBytes {
		return fmt.Errorf("脚本过大（最多 %d 字节）", MaxScriptBytes)
	}
	if r.TimeoutMs < 0 {
		return fmt.Errorf("timeoutMs 不能为负数")
	}
	if r.TimeoutMs == 0 {
		if defaultTimeout <= 0 {
			return fmt.Errorf("timeoutMs 必须大于 0")
		}
	} else if maxTimeout > 0 && time.Duration(r.TimeoutMs)*time.Millisecond > maxTimeout {
		return fmt.Errorf("timeoutMs 不能超过 %d", maxTimeout.Milliseconds())
	}
	if _, err := goja.Compile("rule-"+r.ID, r.Script, false); err != nil {
		return fmt.Errorf("脚本语法错误: %w", err)
	}
	if r.Match.HostRegex != "" {
		if _, err := regexp.Compile(r.Match.HostRegex); err != nil {
			return fmt.Errorf("hostRegex 无效: %w", err)
		}
	}
	if r.Match.PathRegex != "" {
		if _, err := regexp.Compile(r.Match.PathRegex); err != nil {
			return fmt.Errorf("pathRegex 无效: %w", err)
		}
	}
	for _, cidr := range r.Match.ClientCIDRs {
		if cidr == "" {
			continue
		}
		if net.ParseIP(cidr) == nil {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return fmt.Errorf("clientCidrs 中的 %q 不是有效的 IP 或 CIDR", cidr)
			}
		}
	}
	for _, method := range r.Match.Methods {
		if method == "" {
			return fmt.Errorf("methods 不能包含空值")
		}
	}
	return nil
}

func (r Rule) EffectiveTimeout(defaultTimeout, maxTimeout time.Duration) time.Duration {
	timeout := defaultTimeout
	if r.TimeoutMs > 0 {
		timeout = time.Duration(r.TimeoutMs) * time.Millisecond
	}
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	if maxTimeout > 0 && timeout > maxTimeout {
		timeout = maxTimeout
	}
	return timeout
}

func (m Match) Summary() string {
	parts := make([]string, 0, 5)
	if m.Host != "" {
		parts = append(parts, "host="+m.Host)
	}
	if m.HostRegex != "" {
		parts = append(parts, "hostRegex="+m.HostRegex)
	}
	if len(m.Methods) > 0 {
		parts = append(parts, "methods="+strings.Join(m.Methods, ","))
	}
	if m.PathRegex != "" {
		parts = append(parts, "pathRegex="+m.PathRegex)
	}
	if len(m.ClientCIDRs) > 0 {
		parts = append(parts, "clients="+strings.Join(m.ClientCIDRs, ","))
	}
	if len(parts) == 0 {
		return "匹配全部请求"
	}
	return strings.Join(parts, " · ")
}

func CanonicalizeHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for key, values := range h {
		canonical := http.CanonicalHeaderKey(strings.TrimSpace(key))
		if canonical == "" {
			continue
		}
		for _, value := range values {
			out.Add(canonical, value)
		}
	}
	return out
}

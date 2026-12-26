package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const Version = "0.1.0"

var defaultMITMBypassDomains = []string{
	"apple.com",
	"icloud.com",
	"icloud.com.cn",
	"apple.com.cn",
	"mzstatic.com",
	"apple-cloudkit.com",
	"cdn-apple.com",
	"aaplimg.com",
	"itunes.com",
	"icloud-content.com",
	"apple-dns.net",
	"courier-push-apple.com.akadns.net",
	"push-apple.com.akadns.net",
}

type Config struct {
	Version                string
	HTTPListen             string
	HTTPSListen            string
	WebListen              string
	LANIface               string
	ContainerIP            string
	LANSubnet              string
	GatewayIP              string
	InterceptClients       []string
	EnableNftables         bool
	Dataplane              string
	CertMode               string
	StrictNetworkSetup     bool
	PassthroughOnFailure   bool
	PassthroughTTL         time.Duration
	MITMBypassDomains      []string
	MaxBodyBytes           int64
	MaxDecompressedBytes   int64
	FlowLimit              int
	DataDir                string
	AdminUser              string
	AdminPassword          string
	SessionSecret          string
	CookieSecure           bool
	RedactSensitiveHeaders bool
	SensitiveHeaders       []string
	RuleTimeoutDefault     time.Duration
	RuleTimeoutMax         time.Duration
	LogLevel               string
}

func Load() (Config, error) {
	c := Config{
		Version:                Version,
		HTTPListen:             env("HTTP_LISTEN", "0.0.0.0:15080"),
		HTTPSListen:            env("HTTPS_LISTEN", "0.0.0.0:15443"),
		WebListen:              env("WEB_LISTEN", "0.0.0.0:8080"),
		LANIface:               env("LAN_IFACE", "eth0"),
		ContainerIP:            env("CONTAINER_IP", "192.168.0.200"),
		LANSubnet:              env("LAN_SUBNET", "192.168.0.0/24"),
		GatewayIP:              env("LAN_GATEWAY", "192.168.0.1"),
		EnableNftables:         envBool("ENABLE_NFTABLES", true),
		Dataplane:              strings.ToLower(strings.TrimSpace(env("DATAPLANE", "auto"))),
		CertMode:               strings.ToLower(strings.TrimSpace(env("CERT_MODE", "rootca"))),
		StrictNetworkSetup:     envBool("STRICT_NETWORK_SETUP", false),
		PassthroughOnFailure:   envBool("PASSTHROUGH_ON_FAILURE", true),
		PassthroughTTL:         envDuration("PASSTHROUGH_TTL", 30*time.Minute),
		MITMBypassDomains:      loadMITMBypassDomains(),
		MaxBodyBytes:           int64(envInt("MAX_BODY_BYTES", 2*1024*1024)),
		MaxDecompressedBytes:   int64(envInt("MAX_DECOMPRESSED_BYTES", 8*1024*1024)),
		FlowLimit:              envInt("FLOW_LIMIT", 5000),
		DataDir:                env("DATA_DIR", "/data"),
		AdminUser:              env("ADMIN_USER", "admin"),
		AdminPassword:          os.Getenv("ADMIN_PASSWORD"),
		SessionSecret:          os.Getenv("SESSION_SECRET"),
		CookieSecure:           envBool("COOKIE_SECURE", false),
		RedactSensitiveHeaders: envBool("REDACT_SENSITIVE_HEADERS", true),
		SensitiveHeaders:       splitCSV(env("SENSITIVE_HEADERS", "authorization,cookie,set-cookie,proxy-authorization")),
		RuleTimeoutDefault:     time.Duration(envInt("RULE_TIMEOUT_DEFAULT_MS", 300)) * time.Millisecond,
		RuleTimeoutMax:         time.Duration(envInt("RULE_TIMEOUT_MAX_MS", 5000)) * time.Millisecond,
		LogLevel:               strings.ToLower(env("LOG_LEVEL", "info")),
	}

	if c.Dataplane == "" {
		c.Dataplane = "auto"
	}
	if c.CertMode == "" {
		c.CertMode = "rootca"
	}
	if c.MaxBodyBytes <= 0 {
		return c, fmt.Errorf("MAX_BODY_BYTES must be positive")
	}
	if c.MaxDecompressedBytes < c.MaxBodyBytes {
		c.MaxDecompressedBytes = c.MaxBodyBytes
	}
	if c.FlowLimit <= 0 {
		c.FlowLimit = 5000
	}
	if c.RuleTimeoutDefault <= 0 {
		c.RuleTimeoutDefault = 300 * time.Millisecond
	}
	if c.RuleTimeoutMax < c.RuleTimeoutDefault {
		c.RuleTimeoutMax = c.RuleTimeoutDefault
	}

	c.InterceptClients = splitCSV(env("INTERCEPT_CLIENTS", c.LANSubnet))
	if len(c.InterceptClients) == 0 {
		return c, fmt.Errorf("INTERCEPT_CLIENTS must not be empty")
	}
	for i, value := range c.InterceptClients {
		normalized, err := normalizeNetwork(value)
		if err != nil {
			return c, fmt.Errorf("INTERCEPT_CLIENTS[%d]: %w", i, err)
		}
		c.InterceptClients[i] = normalized
	}
	if _, _, err := net.ParseCIDR(c.LANSubnet); err != nil {
		return c, fmt.Errorf("LAN_SUBNET: %w", err)
	}
	if net.ParseIP(c.GatewayIP) == nil {
		return c, fmt.Errorf("LAN_GATEWAY is not an IP: %q", c.GatewayIP)
	}
	if net.ParseIP(c.ContainerIP) == nil {
		return c, fmt.Errorf("CONTAINER_IP is not an IP: %q", c.ContainerIP)
	}
	if strings.TrimSpace(c.LANIface) == "" {
		return c, fmt.Errorf("LAN_IFACE must not be empty")
	}
	switch c.Dataplane {
	case "auto", "nftables", "iptables":
	default:
		return c, fmt.Errorf("DATAPLANE must be auto, nftables, or iptables; got %q", c.Dataplane)
	}
	switch c.CertMode {
	case "rootca", "malformed":
	default:
		return c, fmt.Errorf("CERT_MODE must be rootca or malformed; got %q", c.CertMode)
	}

	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return c, fmt.Errorf("create DATA_DIR: %w", err)
	}
	if c.AdminPassword == "" {
		password, err := loadOrCreateSecret(filepath.Join(c.DataDir, "admin-password"), 18)
		if err != nil {
			return c, fmt.Errorf("load admin password: %w", err)
		}
		c.AdminPassword = password
	}
	if c.SessionSecret == "" {
		secret, err := loadOrCreateSecret(filepath.Join(c.DataDir, "session-secret"), 32)
		if err != nil {
			return c, fmt.Errorf("load session secret: %w", err)
		}
		c.SessionSecret = secret
	}
	return c, nil
}

func (c Config) HTTPPort() int  { return portOf(c.HTTPListen, 15080) }
func (c Config) HTTPSPort() int { return portOf(c.HTTPSListen, 15443) }
func (c Config) WebPort() int   { return portOf(c.WebListen, 8080) }

func portOf(addr string, fallback int) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fallback
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return fallback
	}
	return n
}

func normalizeNetwork(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("empty value")
	}
	if _, _, err := net.ParseCIDR(value); err == nil {
		return value, nil
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return "", fmt.Errorf("invalid IP or CIDR %q", value)
	}
	if ip.To4() != nil {
		return ip.String() + "/32", nil
	}
	return ip.String() + "/128", nil
}

func loadOrCreateSecret(path string, byteLen int) (string, error) {
	if data, err := os.ReadFile(path); err == nil {
		value := strings.TrimSpace(string(data))
		if value != "" {
			return value, nil
		}
	}
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	value := hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		return "", err
	}
	return value, nil
}

func env(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func envInt(key string, fallback int) int {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return fallback
	}
	return n
}

func envDuration(key string, fallback time.Duration) time.Duration {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}
	d, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil {
		return fallback
	}
	return d
}

func loadMITMBypassDomains() []string {
	raw, ok := os.LookupEnv("MITM_BYPASS_DOMAINS")
	if !ok || strings.TrimSpace(raw) == "" {
		return append([]string(nil), defaultMITMBypassDomains...)
	}
	if strings.EqualFold(strings.TrimSpace(raw), "none") {
		return nil
	}
	return splitCSV(raw)
}

func splitCSV(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

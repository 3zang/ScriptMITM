package dataplane

import (
	"strings"
	"testing"

	"github.com/scriptmitm/scriptmitm/internal/config"
)

func TestBuildIPTablesRuleSpecs(t *testing.T) {
	cfg := config.Config{
		LANIface:         "eth0",
		ContainerIP:      "192.168.0.200",
		HTTPListen:       "0.0.0.0:15080",
		HTTPSListen:      "0.0.0.0:15443",
		InterceptClients: []string{"192.168.0.0/24", "192.168.0.60/32"},
	}

	v4, v6, err := buildIPTablesRuleSpecs(cfg)
	if err != nil {
		t.Fatalf("buildIPTablesRuleSpecs: %v", err)
	}
	if len(v4) != 4 {
		t.Fatalf("got %d IPv4 chains, want 4", len(v4))
	}
	if len(v6) != 1 {
		t.Fatalf("got %d IPv6 chains, want 1", len(v6))
	}

	assertHasRule(t, v4[0], "-i eth0 -s 192.168.0.0/24 -p udp --dport 443 -j DROP")
	assertHasRule(t, v4[1], "-i eth0 -d 192.168.0.200 -p tcp --dport 443 -j RETURN")
	assertHasRule(t, v4[1], "-i eth0 -s 192.168.0.60/32 -p tcp --dport 443 -j REDIRECT --to-ports 15443")
	assertHasRule(t, v4[1], "-i eth0 -s 192.168.0.0/24 -p tcp --dport 80 -j REDIRECT --to-ports 15080")
	assertHasRule(t, v4[2], "-i eth0 -o eth0 -s 192.168.0.0/24 -j ACCEPT")
	assertHasRule(t, v4[3], "-o eth0 -s 192.168.0.60/32 -j MASQUERADE")
	assertHasRule(t, v6[0], "-i eth0 -j DROP")
}

func TestBuildIPTablesRuleSpecsRejectsIPv6Client(t *testing.T) {
	cfg := config.Config{
		LANIface:         "eth0",
		ContainerIP:      "192.168.0.200",
		InterceptClients: []string{"2001:db8::/64"},
	}
	if _, _, err := buildIPTablesRuleSpecs(cfg); err == nil || !strings.Contains(err.Error(), "IPv4") {
		t.Fatalf("got error %v, want IPv4 client error", err)
	}
}

func assertHasRule(t *testing.T, spec iptablesChainSpec, want string) {
	t.Helper()
	for _, rule := range spec.rules {
		if strings.Join(rule, " ") == want {
			return
		}
	}
	t.Fatalf("chain %s/%s missing rule %q; got %#v", spec.table, spec.chain, want, spec.rules)
}

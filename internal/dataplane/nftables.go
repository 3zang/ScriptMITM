package dataplane

import (
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/scriptmitm/scriptmitm/internal/config"
)

var ifacePattern = regexp.MustCompile(`^[A-Za-z0-9_.:@+-]+$`)

func BuildNFTConfig(cfg config.Config) (string, error) {
	iface := strings.TrimSpace(cfg.LANIface)
	if iface == "" || !ifacePattern.MatchString(iface) {
		return "", fmt.Errorf("invalid LAN_IFACE %q", cfg.LANIface)
	}
	if len(cfg.InterceptClients) == 0 {
		return "", fmt.Errorf("INTERCEPT_CLIENTS is empty")
	}
	for _, cidr := range cfg.InterceptClients {
		if net.ParseIP(cidr) == nil {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return "", fmt.Errorf("invalid intercept client %q: %w", cidr, err)
			}
		}
	}
	clients := strings.Join(cfg.InterceptClients, ", ")
	httpPort := cfg.HTTPPort()
	httpsPort := cfg.HTTPSPort()

	var b strings.Builder
	fmt.Fprintf(&b, "table inet scriptmitm {\n")
	fmt.Fprintf(&b, "  chain prerouting_filter {\n")
	fmt.Fprintf(&b, "    type filter hook prerouting priority raw; policy accept;\n")
	fmt.Fprintf(&b, "    iifname %q meta nfproto ipv6 drop\n", iface)
	fmt.Fprintf(&b, "    iifname %q ip saddr { %s } udp dport { 80, 443 } drop\n", iface, clients)
	fmt.Fprintf(&b, "  }\n\n")

	fmt.Fprintf(&b, "  chain prerouting_nat {\n")
	fmt.Fprintf(&b, "    type nat hook prerouting priority dstnat; policy accept;\n")
	fmt.Fprintf(&b, "    iifname %q ip daddr %s tcp dport { 80, 443 } return\n", iface, cfg.ContainerIP)
	fmt.Fprintf(&b, "    iifname %q ip saddr { %s } tcp dport 443 redirect to :%d\n", iface, clients, httpsPort)
	fmt.Fprintf(&b, "    iifname %q ip saddr { %s } tcp dport 80 redirect to :%d\n", iface, clients, httpPort)
	fmt.Fprintf(&b, "  }\n\n")

	fmt.Fprintf(&b, "  chain forward {\n")
	fmt.Fprintf(&b, "    type filter hook forward priority filter; policy accept;\n")
	fmt.Fprintf(&b, "    iifname %q oifname %q ip saddr { %s } accept\n", iface, iface, clients)
	fmt.Fprintf(&b, "  }\n\n")

	fmt.Fprintf(&b, "  chain postrouting {\n")
	fmt.Fprintf(&b, "    type nat hook postrouting priority srcnat; policy accept;\n")
	fmt.Fprintf(&b, "    oifname %q ip saddr { %s } masquerade\n", iface, clients)
	fmt.Fprintf(&b, "  }\n")
	fmt.Fprintf(&b, "}\n")
	return b.String(), nil
}

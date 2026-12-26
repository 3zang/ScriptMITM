package dataplane

import (
	"bytes"
	"fmt"
	"net"
	"os/exec"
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

func setupNFTables(cfg config.Config) error {
	script, err := BuildNFTConfig(cfg)
	if err != nil {
		return err
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("nft executable not found: %w", err)
	}
	if exec.Command("nft", "list", "table", "inet", tableName).Run() == nil {
		_ = exec.Command("nft", "delete", "table", "inet", tableName).Run()
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		_ = exec.Command("nft", "delete", "table", "inet", tableName).Run()
		detail := strings.TrimSpace(output.String())
		if strings.Contains(detail, "chain prerouting_nat") && strings.Contains(detail, "No such file or directory") {
			detail += "\nhint: load nftables NAT modules on the Docker host (sudo modprobe nf_tables nf_nat nft_chain_nat nft_nat nf_conntrack); on CentOS 7 kernel 3.10 use DATAPLANE=iptables"
		}
		return fmt.Errorf("apply nftables rules: %w: %s", err, detail)
	}
	return nil
}

func teardownNFTables() {
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	_ = exec.Command("nft", "delete", "table", "inet", tableName).Run()
}

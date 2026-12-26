package dataplane

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/scriptmitm/scriptmitm/internal/config"
)

const (
	iptChainRaw  = "SCRIPTMITM_RAW"
	iptChainPre  = "SCRIPTMITM_PRE"
	iptChainFwd  = "SCRIPTMITM_FWD"
	iptChainPost = "SCRIPTMITM_POST"
)

type iptablesChainSpec struct {
	table   string
	builtin string
	chain   string
	rules   [][]string
}

func setupIPTables(cfg config.Config) error {
	v4, err := findLegacyIPTables("iptables")
	if err != nil {
		return err
	}
	v4Specs, v6Specs, err := buildIPTablesRuleSpecs(cfg)
	if err != nil {
		return err
	}
	for _, spec := range v4Specs {
		if err := replaceIPTablesChain(v4, spec); err != nil {
			teardownIPTablesFamily(v4, v4Specs)
			return err
		}
	}

	v6, v6Err := findLegacyIPTables("ip6tables")
	if v6Err != nil {
		log.Printf("warning: IPv6 drop rules not applied: %v", v6Err)
		return nil
	}
	for _, spec := range v6Specs {
		if err := replaceIPTablesChain(v6, spec); err != nil {
			teardownIPTablesFamily(v6, v6Specs)
			log.Printf("warning: IPv6 drop rules not applied: %v", err)
			return nil
		}
	}
	return nil
}

func teardownIPTables() {
	if v4, err := findLegacyIPTables("iptables"); err == nil {
		teardownIPTablesFamily(v4, iptablesTeardownSpecs())
	}
	if v6, err := findLegacyIPTables("ip6tables"); err == nil {
		teardownIPTablesFamily(v6, iptablesV6TeardownSpecs())
	}
}

func buildIPTablesRuleSpecs(cfg config.Config) ([]iptablesChainSpec, []iptablesChainSpec, error) {
	iface := strings.TrimSpace(cfg.LANIface)
	if iface == "" || !ifacePattern.MatchString(iface) {
		return nil, nil, fmt.Errorf("invalid LAN_IFACE %q", cfg.LANIface)
	}
	if len(cfg.InterceptClients) == 0 {
		return nil, nil, fmt.Errorf("INTERCEPT_CLIENTS is empty")
	}
	containerIP := net.ParseIP(strings.TrimSpace(cfg.ContainerIP))
	if containerIP == nil || containerIP.To4() == nil {
		return nil, nil, fmt.Errorf("CONTAINER_IP must be an IPv4 address, got %q", cfg.ContainerIP)
	}

	clients := make([]string, 0, len(cfg.InterceptClients))
	for _, value := range cfg.InterceptClients {
		value = strings.TrimSpace(value)
		ip, _, err := net.ParseCIDR(value)
		if err != nil {
			ip = net.ParseIP(value)
			if ip == nil {
				return nil, nil, fmt.Errorf("invalid intercept client %q", value)
			}
			if ip.To4() == nil {
				return nil, nil, fmt.Errorf("intercept client %q is not IPv4; the iptables backend only intercepts IPv4", value)
			}
			value = ip.String() + "/32"
		} else if ip.To4() == nil {
			return nil, nil, fmt.Errorf("intercept client %q is not IPv4; the iptables backend only intercepts IPv4", value)
		}
		clients = append(clients, value)
	}

	httpPort := cfg.HTTPPort()
	httpsPort := cfg.HTTPSPort()

	rawRules := make([][]string, 0, len(clients)*2)
	preRules := [][]string{
		{"-i", iface, "-d", containerIP.To4().String(), "-p", "tcp", "--dport", "80", "-j", "RETURN"},
		{"-i", iface, "-d", containerIP.To4().String(), "-p", "tcp", "--dport", "443", "-j", "RETURN"},
	}
	fwdRules := make([][]string, 0, len(clients))
	postRules := make([][]string, 0, len(clients))

	for _, cidr := range clients {
		rawRules = append(rawRules,
			[]string{"-i", iface, "-s", cidr, "-p", "udp", "--dport", "80", "-j", "DROP"},
			[]string{"-i", iface, "-s", cidr, "-p", "udp", "--dport", "443", "-j", "DROP"},
		)
		preRules = append(preRules,
			[]string{"-i", iface, "-s", cidr, "-p", "tcp", "--dport", "443", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", httpsPort)},
			[]string{"-i", iface, "-s", cidr, "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", httpPort)},
		)
		fwdRules = append(fwdRules, []string{"-i", iface, "-o", iface, "-s", cidr, "-j", "ACCEPT"})
		postRules = append(postRules, []string{"-o", iface, "-s", cidr, "-j", "MASQUERADE"})
	}

	v4Specs := []iptablesChainSpec{
		{table: "raw", builtin: "PREROUTING", chain: iptChainRaw, rules: rawRules},
		{table: "nat", builtin: "PREROUTING", chain: iptChainPre, rules: preRules},
		{table: "filter", builtin: "FORWARD", chain: iptChainFwd, rules: fwdRules},
		{table: "nat", builtin: "POSTROUTING", chain: iptChainPost, rules: postRules},
	}
	v6Specs := []iptablesChainSpec{
		{table: "raw", builtin: "PREROUTING", chain: iptChainRaw, rules: [][]string{{"-i", iface, "-j", "DROP"}}},
	}
	return v4Specs, v6Specs, nil
}

func iptablesTeardownSpecs() []iptablesChainSpec {
	return []iptablesChainSpec{
		{table: "raw", builtin: "PREROUTING", chain: iptChainRaw},
		{table: "nat", builtin: "PREROUTING", chain: iptChainPre},
		{table: "filter", builtin: "FORWARD", chain: iptChainFwd},
		{table: "nat", builtin: "POSTROUTING", chain: iptChainPost},
	}
}

func iptablesV6TeardownSpecs() []iptablesChainSpec {
	return []iptablesChainSpec{
		{table: "raw", builtin: "PREROUTING", chain: iptChainRaw},
	}
}

func replaceIPTablesChain(bin string, spec iptablesChainSpec) error {
	for i := 0; i < 32; i++ {
		if err := runIPTables(bin, "-t", spec.table, "-D", spec.builtin, "-j", spec.chain); err != nil {
			break
		}
	}
	if err := runIPTables(bin, "-t", spec.table, "-N", spec.chain); err != nil {
		if flushErr := runIPTables(bin, "-t", spec.table, "-F", spec.chain); flushErr != nil {
			return fmt.Errorf("prepare %s chain %s: create failed (%v), flush failed: %w", spec.table, spec.chain, err, flushErr)
		}
	}
	for _, rule := range spec.rules {
		args := append([]string{"-t", spec.table, "-A", spec.chain}, rule...)
		if err := runIPTables(bin, args...); err != nil {
			return fmt.Errorf("append %s rule to %s: %w", spec.table, spec.chain, err)
		}
	}
	if err := runIPTables(bin, "-t", spec.table, "-I", spec.builtin, "1", "-j", spec.chain); err != nil {
		return fmt.Errorf("hook %s into %s/%s: %w", spec.chain, spec.table, spec.builtin, err)
	}
	return nil
}

func teardownIPTablesFamily(bin string, specs []iptablesChainSpec) {
	for _, spec := range specs {
		for i := 0; i < 32; i++ {
			if err := runIPTables(bin, "-t", spec.table, "-D", spec.builtin, "-j", spec.chain); err != nil {
				break
			}
		}
		_ = runIPTables(bin, "-t", spec.table, "-F", spec.chain)
		_ = runIPTables(bin, "-t", spec.table, "-X", spec.chain)
	}
}

func runIPTables(bin string, args ...string) error {
	fullArgs := append([]string{"-w", "5"}, args...)
	cmd := exec.Command(bin, fullArgs...)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(output.String())
		if detail != "" {
			return fmt.Errorf("%s %s: %w: %s", filepath.Base(bin), strings.Join(args, " "), err, detail)
		}
		return fmt.Errorf("%s %s: %w", filepath.Base(bin), strings.Join(args, " "), err)
	}
	return nil
}

func findLegacyIPTables(base string) (string, error) {
	for _, name := range []string{base + "-legacy", base} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		version, versionErr := exec.Command(path, "--version").CombinedOutput()
		if versionErr == nil && strings.Contains(strings.ToLower(string(version)), "nf_tables") {
			continue
		}
		return path, nil
	}
	return "", fmt.Errorf("%s legacy backend not found; install the iptables package", base)
}

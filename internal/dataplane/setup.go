package dataplane

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"

	"github.com/scriptmitm/scriptmitm/internal/config"
)

const tableName = "scriptmitm"

func Setup(cfg config.Config) error {
	if !cfg.EnableNftables {
		return nil
	}
	if err := ensureSysctl("/proc/sys/net/ipv4/ip_forward", "1"); err != nil {
		if cfg.StrictNetworkSetup {
			return fmt.Errorf("enable ip_forward: %w", err)
		}
		log.Printf("warning: enable ip_forward: %v", err)
	}
	for _, path := range []string{
		"/proc/sys/net/ipv4/conf/all/send_redirects",
		"/proc/sys/net/ipv4/conf/default/send_redirects",
		"/proc/sys/net/ipv4/conf/" + cfg.LANIface + "/send_redirects",
	} {
		if err := ensureSysctl(path, "0"); err != nil {
			if cfg.StrictNetworkSetup {
				return fmt.Errorf("disable redirects (%s): %w", path, err)
			}
			log.Printf("warning: disable redirects (%s): %v", path, err)
		}
	}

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
	var stderr bytes.Buffer
	cmd.Stdout = &stderr
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if strings.Contains(detail, "chain prerouting_nat") && strings.Contains(detail, "No such file or directory") {
			detail += "\nhint: load nftables NAT modules on the Docker host: sudo modprobe nf_tables nf_nat nft_chain_nat nft_nat nf_conntrack"
		}
		return fmt.Errorf("apply nftables rules: %w: %s", err, detail)
	}
	return nil
}

func Teardown() {
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	_ = exec.Command("nft", "delete", "table", "inet", tableName).Run()
}

// ensureSysctl accepts a read-only /proc/sys when Docker already applied the
// value through Compose's sysctls setting.
func ensureSysctl(path, value string) error {
	current, readErr := os.ReadFile(path)
	if readErr == nil && strings.TrimSpace(string(current)) == value {
		return nil
	}
	if err := os.WriteFile(path, []byte(value+"\n"), 0o644); err != nil {
		if readErr == nil {
			return fmt.Errorf("set %s to %q (currently %q): %w", path, value, strings.TrimSpace(string(current)), err)
		}
		return fmt.Errorf("set %s to %q: %w", path, value, err)
	}
	return nil
}

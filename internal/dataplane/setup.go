package dataplane

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/scriptmitm/scriptmitm/internal/config"
)

const tableName = "scriptmitm"

var (
	activeMu        sync.Mutex
	activeDataplane string
)

// Setup configures the transparent gateway inside the container network
// namespace. The iptables backend is selected explicitly on CentOS 7 because
// its 3.10 kernel does not provide nftables NAT support.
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

	plane := strings.ToLower(strings.TrimSpace(cfg.Dataplane))
	if plane == "" {
		plane = "auto"
	}

	switch plane {
	case "nftables", "iptables":
		if err := setupDataplane(plane, cfg); err != nil {
			return err
		}
		setActiveDataplane(plane)
		log.Printf("transparent gateway dataplane: %s", dataplaneLabel(plane))
		return nil
	case "auto":
		order := []string{"nftables", "iptables"}
		if kernelPrefersIPTables() {
			order = []string{"iptables", "nftables"}
		}
		failures := make([]string, 0, len(order))
		for i, candidate := range order {
			if err := setupDataplane(candidate, cfg); err == nil {
				setActiveDataplane(candidate)
				log.Printf("transparent gateway dataplane: %s", dataplaneLabel(candidate))
				return nil
			} else {
				failures = append(failures, fmt.Sprintf("%s: %v", candidate, err))
				if i < len(order)-1 {
					log.Printf("warning: %s dataplane unavailable, trying fallback: %v", candidate, err)
				}
			}
		}
		return fmt.Errorf("no transparent dataplane available: %s", strings.Join(failures, "; "))
	default:
		return fmt.Errorf("unsupported DATAPLANE %q (use auto, nftables, or iptables)", plane)
	}
}

func setupDataplane(plane string, cfg config.Config) error {
	switch plane {
	case "nftables":
		return setupNFTables(cfg)
	case "iptables":
		return setupIPTables(cfg)
	default:
		return fmt.Errorf("unsupported dataplane %q", plane)
	}
}

func dataplaneLabel(plane string) string {
	if plane == "iptables" {
		return "iptables (legacy)"
	}
	return plane
}

// kernelPrefersIPTables avoids a doomed nftables attempt on CentOS 7, whose
// 3.10 kernel predates nf_tables NAT support (added in Linux 3.18).
func kernelPrefersIPTables() bool {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return false
	}
	parts := strings.SplitN(strings.TrimSpace(string(data)), ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minorText := parts[1]
	for i, r := range minorText {
		if r < '0' || r > '9' {
			minorText = minorText[:i]
			break
		}
	}
	minor, err := strconv.Atoi(minorText)
	if err != nil {
		return false
	}
	return major < 3 || (major == 3 && minor < 18)
}

func Teardown() {
	activeMu.Lock()
	plane := activeDataplane
	activeDataplane = ""
	activeMu.Unlock()

	switch plane {
	case "nftables":
		teardownNFTables()
	case "iptables":
		teardownIPTables()
	}
}

func setActiveDataplane(plane string) {
	activeMu.Lock()
	activeDataplane = plane
	activeMu.Unlock()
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

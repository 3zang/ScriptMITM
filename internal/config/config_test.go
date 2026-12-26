package config

import (
	"os"
	"reflect"
	"testing"
)

func unsetEnvForTest(t *testing.T, key string) {
	t.Helper()
	old, existed := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv(key, old)
			return
		}
		_ = os.Unsetenv(key)
	})
}

func TestLoadMITMBypassDomainsDefaults(t *testing.T) {
	unsetEnvForTest(t, "MITM_BYPASS_DOMAINS")
	got := loadMITMBypassDomains()
	if len(got) == 0 {
		t.Fatal("default bypass list is empty")
	}
	for _, domain := range []string{"apple.com", "icloud.com", "push-apple.com.akadns.net"} {
		found := false
		for _, value := range got {
			if value == domain {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("default bypass list is missing %q", domain)
		}
	}
}

func TestLoadMITMBypassDomainsEmptyUsesDefaults(t *testing.T) {
	t.Setenv("MITM_BYPASS_DOMAINS", "  ")
	got := loadMITMBypassDomains()
	if len(got) == 0 || got[0] != "apple.com" {
		t.Fatalf("empty env did not use defaults: %#v", got)
	}
}

func TestLoadMITMBypassDomainsNone(t *testing.T) {
	t.Setenv("MITM_BYPASS_DOMAINS", " None ")
	if got := loadMITMBypassDomains(); got != nil {
		t.Fatalf("MITM_BYPASS_DOMAINS=none returned %#v, want nil", got)
	}
}

func TestLoadMITMBypassDomainsCustom(t *testing.T) {
	t.Setenv("MITM_BYPASS_DOMAINS", " Example.COM, *.internal.test ,, ")
	want := []string{"Example.COM", "*.internal.test"}
	if got := loadMITMBypassDomains(); !reflect.DeepEqual(got, want) {
		t.Fatalf("custom bypass list = %#v, want %#v", got, want)
	}
}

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

func setMinimalConfigLoadEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DATA_DIR", t.TempDir())
	t.Setenv("ADMIN_PASSWORD", "test-password")
	t.Setenv("SESSION_SECRET", "test-session-secret-0123456789abcdef")
}

func TestLoadCertModeDefaultRootCA(t *testing.T) {
	unsetEnvForTest(t, "CERT_MODE")
	setMinimalConfigLoadEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.CertMode != "rootca" {
		t.Fatalf("CertMode = %q, want rootca", cfg.CertMode)
	}
}

func TestLoadCertModeMalformedNormalizesValue(t *testing.T) {
	t.Setenv("CERT_MODE", "  MALFORMED  ")
	setMinimalConfigLoadEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.CertMode != "malformed" {
		t.Fatalf("CertMode = %q, want malformed", cfg.CertMode)
	}
}

func TestLoadCertModeRejectsUnknownValue(t *testing.T) {
	t.Setenv("CERT_MODE", "legacy")
	setMinimalConfigLoadEnv(t)
	if _, err := Load(); err == nil {
		t.Fatal("Load succeeded with an unsupported CERT_MODE")
	}
}

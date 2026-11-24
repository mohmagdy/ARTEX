package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 票据 01：OOB 配置接线Test。默认启用+公共Service；可配Custom地址与 token；
// 启用但地址为Empty且用户显式Write了 oob 块 → 明确Failed（不静默回退）。

func TestOOBOptionsDefaults(t *testing.T) {
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	r := OOBOptions().Resolve()
	if !r.Enabled {
		t.Fatal("OOB should be enabled by default")
	}
	if r.ServerURL == "" || !strings.Contains(r.ServerURL, "oast.") {
		t.Fatalf("默认应为公共Service: %q", r.ServerURL)
	}
}

func TestOOBOptionsSelfHosted(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"oob":{"enabled":true,"server_url":"https://oob.example.com","token":"tok"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	r := OOBOptions().Resolve()
	if !r.Enabled || r.ServerURL != "https://oob.example.com" || r.Token != "tok" {
		t.Fatalf("Self-built config not applied: %+v", r)
	}
}

func TestOOBOptionsDisabled(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"oob":{"enabled":false}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if r := OOBOptions().Resolve(); r.Enabled {
		t.Fatal("enabled:false should disable OOB")
	}
}

func TestOOBOptionsExplicitEmptyServerDoesNotFallBack(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"oob":{"enabled":true,"server_url":""}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	r := OOBOptions().Resolve()
	if !r.Enabled {
		t.Fatal("Explicit enabled:true should keep enabled")
	}
	if r.ServerURL != "" {
		t.Fatalf("显式Empty server_url 不得静默回退公共Service: %q", r.ServerURL)
	}
}

func TestOOBOptionsExplicitEmptyBlockDoesNotFallBack(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"oob":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if r := OOBOptions().Resolve(); r.ServerURL != "" {
		t.Fatalf("显式 oob 块缺少 server_url 不得静默回退公共Service: %q", r.ServerURL)
	}
}

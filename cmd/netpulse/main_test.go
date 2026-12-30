package main

import (
	"testing"
)

func TestCLISubcommandsSafeDefaults(t *testing.T) {
	if testing.Short() {
		t.Skip("smoke CLI con sondeos del host (audit/autostart/tunnel): omitido en modo -short")
	}
	dir := t.TempDir()
	cases := [][]string{
		{"help"},
		{"version"},
		{"pqc-health"},
		{"identity", "--state-dir", dir},
		{"status", "--state-dir", dir},
		{"audit", "--state-dir", dir},
		{"audit", "--state-dir", dir, "--reset-gateway-pin"},
		{"dns-health", "--state-dir", dir, "--offline"},
		{"check", "--state-dir", dir, "paypa1-secure.top"},
		{"rules", "--state-dir", dir, "--allow", "safe.example.org"},
		{"socks5-test", "--state-dir", dir, "169.254.169.254", "80"},
		{"optimize", "--state-dir", dir},
		{"rollback", "--state-dir", dir, "--all"},
		{"autostart", "--state-dir", dir},
		{"peers", "--state-dir", dir},
		{"tunnel", "--state-dir", dir},
	}
	for _, args := range cases {
		if code := runCommand(args); code != 0 {
			t.Fatalf("command %v returned non-zero exit %d", args, code)
		}
	}
	if code := runCommand([]string{"unknown-cmd-xyz"}); code == 0 {
		t.Fatal("expected unknown subcommand to fail")
	}
	if code := runCommand([]string{"check", "--state-dir", dir}); code == 0 {
		t.Fatal("expected check without target to fail")
	}
}

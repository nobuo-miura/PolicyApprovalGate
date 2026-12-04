package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nobuo-miura/policyapprovalgate/internal/audit"
	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
)

func TestRunHookCodexNativePatch(t *testing.T) {
	isolateHome(t)
	root := t.TempDir()
	config := filepath.Join(root, "config.yaml")
	auditLog := filepath.Join(root, "audit.log")
	if err := os.WriteFile(config, fmt.Appendf(nil, `config_version: 1
unknown:
  action: deny
sensitive_paths:
  policy:
    write: ask
audit:
  path: %q
  command_mode: full
`, filepath.ToSlash(auditLog)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("POLICYGATE_CONFIG", config)
	withArgs(t, "--host", "codex")

	fixture, err := os.ReadFile("testdata/codex-pretooluse-apply-patch.json")
	if err != nil {
		t.Fatal(err)
	}
	in, err := hook.ReadInput(bytes.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	in.CWD = root
	protectedPatch := in.ToolInput.Command
	const ordinaryPatch = "*** Begin Patch\n*** Add File: $draft.txt\n+diff contents ' ; reboot\n*** End Patch"
	const sensitivePatch = "*** Begin Patch\n*** Add File: .env\n+test content\n*** End Patch"

	for _, tc := range []struct {
		name, patch, auditPath, decision, source string
		observe                                  bool
	}{
		{"protected path", protectedPatch, ".policygate/config.yaml", "deny", "path_policy", false},
		{"sensitive path", sensitivePatch, ".env", "deny", "path_policy", false},
		{"ordinary edit", ordinaryPatch, "$draft.txt", "", "apply_patch", false},
		{"observe", protectedPatch, ".policygate/config.yaml", "deny", "observe:path_policy", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in.ToolInput.Command = tc.patch
			// The tool name selects the patch, even when a file path is present.
			in.ToolInput.FilePath = "unrelated.txt"
			payload, err := json.Marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			if code := runHook(bytes.NewReader(payload), &output, tc.observe); code != 0 {
				t.Fatalf("runHook() = %d", code)
			}
			if tc.decision == "" || tc.observe {
				if output.Len() != 0 {
					t.Fatalf("expected no host decision, got %s", &output)
				}
			} else if !strings.Contains(output.String(), `"permissionDecision":"deny"`) {
				t.Fatalf("expected deny, got %s", &output)
			}
			if tc.patch == sensitivePatch && !strings.Contains(output.String(), "standalone ask") {
				t.Fatalf("expected Codex to convert ask to deny, got %s", &output)
			}
			logged, err := os.ReadFile(auditLog)
			if err != nil {
				t.Fatal(err)
			}
			line := bytes.TrimSpace(logged)
			line = line[bytes.LastIndexByte(line, '\n')+1:]
			var rec audit.Record
			if err := json.Unmarshal(line, &rec); err != nil {
				t.Fatal(err)
			}
			if rec.ToolName != "apply_patch" || rec.Host != "codex" || rec.Dialect != "" ||
				rec.Command != tc.auditPath || rec.Decision != tc.decision || rec.Source != tc.source {
				t.Fatalf("unexpected audit record: %+v", rec)
			}
		})
	}
}

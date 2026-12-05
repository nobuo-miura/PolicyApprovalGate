package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var testProgramNames = []string{"policygate", "policygate.exe"}

// testCodexSource is the path Codex names the config file by in [hooks.state].
const testCodexSource = "/home/u/.codex/config.toml"

// testIsCodexSource accepts the keys of testCodexSource, standing in for the
// file system check resolveCodexConfig makes.
func testIsCodexSource(path string) bool { return path == testCodexSource }

func TestNamesPolicygateRecognizesRegistrations(t *testing.T) {
	matching := []string{
		"/usr/local/bin/policygate --host claude",
		"/opt/homebrew/bin/policygate --host codex",
		`C:\Users\x\.policygate\bin\policygate.exe --host claude`,
		// The documented way to give each host its own policy hides the binary
		// behind env, so the first token is not the program.
		"/usr/bin/env POLICYGATE_CONFIG=/home/x/.policygate/claude.yaml /usr/local/bin/policygate --host claude",
		// quoteHookPath quotes a path containing spaces.
		"'/Users/a b/.policygate/bin/policygate' --host claude",
		`"C:\Program Files\policygate.exe" --host claude`,
		// A case-insensitive filesystem runs the same binary either way.
		"/usr/local/bin/POLICYGATE --host claude",
		// quoteHookPath quotes a path containing =, which would otherwise be
		// read as an assignment.
		"'/opt/build=local/policygate' --host codex",
	}
	for _, cmd := range matching {
		if !namesPolicygate(cmd, testProgramNames) {
			t.Errorf("namesPolicygate(%q) = false, want true", cmd)
		}
	}

	other := []string{
		"/usr/local/bin/other-tool",
		"/usr/local/bin/policygate-wrapper --host claude",
		"",
		// A flag or an assignment that merely mentions the name is not the
		// program being run.
		"/usr/local/bin/audit --tool=policygate",
		"/usr/local/bin/audit --exclude policygate-old",
		// The name alone is not a registration. Another tool taking a path to
		// policygate as an argument must not be mistaken for one, or uninstall
		// deletes somebody else's hook.
		"/usr/local/bin/audit-tool --exclude /tmp/policygate",
		"/usr/local/bin/watch /opt/homebrew/bin/policygate",
		"/usr/local/bin/policygate",
		"/usr/local/bin/policygate --version",
		// The program is echo; the path and --host are its arguments.
		"/bin/echo /old/bin/policygate --host codex",
		// Unquoted, the first word is an assignment, and the shell runs --host.
		"build=local/policygate --host codex",
		"/bin/true && /usr/local/bin/policygate --host claude",
	}
	for _, cmd := range other {
		if namesPolicygate(cmd, testProgramNames) {
			t.Errorf("namesPolicygate(%q) = true, want false", cmd)
		}
	}
}

// A renamed binary must still recognize what it wrote, or a second install
// appends a duplicate registration instead of replacing the first.
func TestHookProgramNamesIncludesARenamedBinary(t *testing.T) {
	names := hookProgramNames("/tmp/pg-check")
	if !namesPolicygate("/tmp/pg-check --host claude", names) {
		t.Error("a renamed binary did not recognize its own registration")
	}
	if !namesPolicygate("/usr/local/bin/policygate --host claude", names) {
		t.Error("a renamed binary stopped recognizing the canonical name")
	}

	canonical := hookProgramNames("/usr/local/bin/policygate")
	if len(canonical) != 2 {
		t.Errorf("hookProgramNames() = %v, want no duplicate of the canonical name", canonical)
	}
}

func TestQuoteHookPathOnlyQuotesWhenNeeded(t *testing.T) {
	if got := quoteHookPath("/usr/local/bin/policygate"); got != "/usr/local/bin/policygate" {
		t.Errorf("quoteHookPath() = %q, want the path unquoted", got)
	}
	for _, p := range []string{"/Users/a b/policygate", "/opt/build=local/policygate", "/opt/a$b/policygate"} {
		got := quoteHookPath(p)
		if !strings.Contains(got, p) || got[0] == '/' {
			t.Errorf("quoteHookPath(%q) = %q, want a quoted path", p, got)
		}
		if command := hookCommand(p, "codex", ""); !namesPolicygate(command, testProgramNames) {
			t.Errorf("namesPolicygate(%q) = false for a command hookCommand wrote", command)
		}
	}
}

func TestRewriteClaudeSettingsCreatesRegistration(t *testing.T) {
	out, err := rewriteClaudeSettings(nil, "/bin/policygate --host claude", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Hooks struct {
			PreToolUse []struct {
				Matcher string `json:"matcher"`
				Hooks   []struct {
					Type    string `json:"type"`
					Command string `json:"command"`
				} `json:"hooks"`
			} `json:"PreToolUse"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out)
	}
	// Claude Code on Windows carries commands through a PowerShell tool as
	// well as a Bash one, and a matcher of "Bash" alone leaves that traffic
	// unexamined. Each tool gets its own group rather than an alternation,
	// so a matcher compared literally still matches.
	groups := parsed.Hooks.PreToolUse
	registered := map[string]string{}
	for _, group := range groups {
		if len(group.Hooks) != 1 {
			t.Fatalf("unexpected registration: %s", out)
		}
		registered[group.Matcher] = group.Hooks[0].Command
	}
	for _, matcher := range claudeMatchers {
		if got := registered[matcher]; got != "/bin/policygate --host claude" {
			t.Errorf("matcher %q registered %q", matcher, got)
		}
	}
	if len(registered) != len(claudeMatchers) {
		t.Errorf("registered %d matchers, want %d: %s", len(registered), len(claudeMatchers), out)
	}
}

// Rewriting one key must not reorder or drop the rest of a file the user
// maintains by hand.
func TestRewriteClaudeSettingsPreservesUnrelatedKeysAndOrder(t *testing.T) {
	original := []byte(`{"model":"opus","hooks":{"PostToolUse":[]},"permissions":{"allow":["Read"]}}`)

	out, err := rewriteClaudeSettings(original, "/bin/policygate --host claude", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	modelAt := strings.Index(string(out), `"model"`)
	hooksAt := strings.Index(string(out), `"hooks"`)
	permsAt := strings.Index(string(out), `"permissions"`)
	if modelAt < 0 || hooksAt < 0 || permsAt < 0 {
		t.Fatalf("a key was dropped: %s", out)
	}
	if modelAt > hooksAt || hooksAt > permsAt {
		t.Errorf("keys were reordered: %s", out)
	}
	if !strings.Contains(string(out), "PostToolUse") {
		t.Errorf("an unrelated hook event was dropped: %s", out)
	}
}

func TestRewriteClaudeSettingsIsIdempotent(t *testing.T) {
	const command = "/bin/policygate --host claude"
	once, err := rewriteClaudeSettings(nil, command, testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	twice, err := rewriteClaudeSettings(once, command, testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(once) != string(twice) {
		t.Errorf("a second install changed the file:\n%s\n---\n%s", once, twice)
	}
}

// An upgrade that moves the binary must replace the old registration rather
// than leave two gates registered.
func TestRewriteClaudeSettingsReplacesAMovedBinary(t *testing.T) {
	original := []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/usr/local/bin/policygate --host claude"}]}]}}`)

	out, err := rewriteClaudeSettings(original, "/opt/homebrew/bin/policygate --host claude", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "/usr/local/bin/policygate") {
		t.Errorf("the old registration survived: %s", out)
	}
	if got := strings.Count(string(out), "--host claude"); got != len(claudeMatchers) {
		t.Errorf("registered %d times, want one per matcher (%d): %s", got, len(claudeMatchers), out)
	}
}

func TestRewriteClaudeSettingsKeepsOtherHooksOnUninstall(t *testing.T) {
	original := []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/usr/local/bin/other-tool"},{"type":"command","command":"/bin/policygate --host claude"}]}]}}`)

	out, err := rewriteClaudeSettings(original, "/bin/policygate --host claude", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "policygate") {
		t.Errorf("the registration survived uninstall: %s", out)
	}
	if !strings.Contains(string(out), "other-tool") {
		t.Errorf("an unrelated hook was removed: %s", out)
	}
}

// Removing the last hook should leave no empty scaffolding behind.
func TestRewriteClaudeSettingsDropsEmptyScaffolding(t *testing.T) {
	original := []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/bin/policygate --host claude"}]}]}}`)

	out, err := rewriteClaudeSettings(original, "/bin/policygate --host claude", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "hooks") {
		t.Errorf("an empty hooks object was left behind: %s", out)
	}
}

func TestRewriteClaudeSettingsRejectsMalformedJSON(t *testing.T) {
	if _, err := rewriteClaudeSettings([]byte("{not json"), "/bin/policygate --host claude", testProgramNames, true); err == nil {
		t.Error("expected an error rather than a silently rewritten file")
	}
}

func TestRewriteCodexConfigAppendsAndReplaces(t *testing.T) {
	original := []byte("model = \"gpt-5\"\n")

	out, err := rewriteCodexConfig(original, testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `model = "gpt-5"`) {
		t.Errorf("existing configuration was lost: %s", out)
	}
	if !strings.Contains(string(out), codexBlockStart) || !strings.Contains(string(out), codexBlockEnd) {
		t.Errorf("the managed block is not delimited: %s", out)
	}
	if !strings.Contains(string(out), `matcher = "^(Bash|apply_patch)$"`) {
		t.Errorf("the managed block must match Bash and native patches: %s", out)
	}

	again, err := rewriteCodexConfig(out, testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(out) {
		t.Errorf("a second install changed the file:\n%s\n---\n%s", out, again)
	}

	// A moved binary replaces the block rather than appending another.
	moved, err := rewriteCodexConfig(out, testIsCodexSource, "/opt/pg/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(moved), codexBlockStart) != 1 {
		t.Errorf("expected exactly one managed block: %s", moved)
	}
	if strings.Contains(string(moved), `command = "/bin/policygate --host codex"`) {
		t.Errorf("the old command survived: %s", moved)
	}

	removed, err := rewriteCodexConfig(moved, testIsCodexSource, "/opt/homebrew/bin/policygate --host codex", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(removed), "policygate") {
		t.Errorf("the block survived uninstall: %s", removed)
	}
	if !strings.Contains(string(removed), `model = "gpt-5"`) {
		t.Errorf("uninstall removed unrelated configuration: %s", removed)
	}
}

func TestRewriteCodexConfigUpgradesBashOnlyRegistration(t *testing.T) {
	const unrelated = `[[hooks.PreToolUse]]
matcher = "^mcp__other__tool$"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "other-tool"
`
	old := unrelated + "\n" + codexBlockStart + `
[[hooks.PreToolUse]]
matcher = "^Bash$"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "/old/bin/policygate --host codex"
` + codexBlockEnd + "\n"
	out, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), unrelated) || strings.Count(string(out), codexBlockStart) != 1 ||
		!strings.Contains(string(out), `matcher = "^(Bash|apply_patch)$"`) || strings.Contains(string(out), "/old/bin/") {
		t.Fatalf("registration was not upgraded in place:\n%s", out)
	}
}

// Codex appends the tables it writes, such as the trust records in
// [hooks.state], before the file's trailing comment. When the managed block is
// last in the file, they land inside it and must survive a reinstall.
func TestRewriteCodexConfigKeepsTablesCodexAppendedInsideTheBlock(t *testing.T) {
	const foreign = `[hooks.state]

[hooks.state."/home/u/.codex/hooks.json:stop:0:0"]
trusted_hash = "sha256:abc"

[apps.some_app]
enabled = false`
	old := "model = \"gpt-5\"\n\n" + codexBlockStart + `
[[hooks.PreToolUse]] # policygate
matcher = "^Bash$"

[[ hooks.PreToolUse.hooks ]]
type = "command"
command = "/old/bin/policygate --host codex"

` + foreign + "\n" + codexBlockEnd + "\n"

	out, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	if !strings.Contains(got, foreign) {
		t.Fatalf("tables Codex wrote were lost:\n%s", got)
	}
	if !strings.Contains(outsideCodexBlock(t, out), foreign) {
		t.Errorf("foreign tables are still inside the managed block:\n%s", got)
	}
	if strings.Contains(got, "/old/bin/") || strings.Count(got, "[[hooks.PreToolUse]]") != 1 {
		t.Errorf("the old registration was not replaced:\n%s", got)
	}

	again, err := rewriteCodexConfig(out, testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != got {
		t.Errorf("a second install changed the file:\n%s\n---\n%s", got, again)
	}

	removed, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := "model = \"gpt-5\"\n\n" + foreign + "\n"; string(removed) != want {
		t.Errorf("uninstall = %q, want %q", removed, want)
	}
}

// codexBlock wraps body in the managed block's markers after a line of the
// user's own configuration.
func codexBlock(body string) string {
	return "model = \"gpt-5\"\n\n" + codexBlockStart + "\n" + body + codexBlockEnd + "\n"
}

// outsideCodexBlock returns the file without the managed block.
func outsideCodexBlock(t *testing.T, out []byte) string {
	t.Helper()
	before, rest, found := strings.Cut(string(out), codexBlockStart)
	if !found {
		t.Fatalf("no managed block:\n%s", out)
	}
	_, after, found := strings.Cut(rest, codexBlockEnd)
	if !found {
		t.Fatalf("the managed block is not closed:\n%s", out)
	}
	return before + after
}

// A [[hooks.PreToolUse.hooks]] table belongs to the latest [[hooks.PreToolUse]]
// element even with another table in between. Keeping it while dropping its
// element would define hooks.PreToolUse as a plain table, which the new
// [[hooks.PreToolUse]] then contradicts.
func TestRewriteCodexConfigOwnsHookTablesAcrossAnUnrelatedTable(t *testing.T) {
	old := codexBlock(`[[hooks.PreToolUse]]
matcher = "^Bash$"

[apps.some_app]
enabled = false

[[hooks.PreToolUse.hooks]]
type = "command"
command = "/old/bin/policygate --host codex"
`)
	out, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	before := outsideCodexBlock(t, out)
	if !strings.Contains(before, "[apps.some_app]\nenabled = false") {
		t.Errorf("the unrelated table was not kept outside the block:\n%s", out)
	}
	if strings.Contains(before, "hooks.PreToolUse") || strings.Contains(string(out), "/old/bin/") {
		t.Errorf("part of the old registration survived:\n%s", out)
	}
	if strings.Count(string(out), "[[hooks.PreToolUse]]") != 1 || strings.Count(string(out), "[[hooks.PreToolUse.hooks]]") != 1 {
		t.Errorf("expected exactly one registration:\n%s", out)
	}

	removed, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := "model = \"gpt-5\"\n\n[apps.some_app]\nenabled = false\n"; string(removed) != want {
		t.Errorf("uninstall = %q, want %q", removed, want)
	}
}

// Headers and values TOML treats as the same must be recognized as the
// registration however they are spelled.
func TestRewriteCodexConfigRecognizesEquivalentTOMLSpellings(t *testing.T) {
	old := codexBlock(`[[ hooks . "PreToolUse" ]] # "local"
matcher = "^Bash$"

[[hooks.'PreToolUse'."hooks"]]   # trailing comment
type = "command"
"command" = '/old/bin/policygate --host codex'
`)
	out, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := outsideCodexBlock(t, out); got != "model = \"gpt-5\"\n\n\n" {
		t.Errorf("the old registration was kept as foreign content:\n%s", out)
	}
	if strings.Contains(string(out), "/old/bin/") || strings.Count(string(out), "[[hooks.PreToolUse]]") != 1 {
		t.Errorf("expected only the new registration:\n%s", out)
	}

	removed, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(removed) != "model = \"gpt-5\"\n" {
		t.Errorf("uninstall left part of the registration: %q", removed)
	}
}

// Each [[hooks.PreToolUse]] header adds an element; a hook somebody appended
// after the registration is theirs, not policygate's.
func TestRewriteCodexConfigKeepsAnotherHookAppendedInsideTheBlock(t *testing.T) {
	const other = `[[hooks.PreToolUse]]
matcher = "^mcp__other__tool$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "other-tool --check"`
	old := codexBlock(`[[hooks.PreToolUse]]
matcher = "^Bash$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "/old/bin/policygate --host codex"

` + other + "\n")
	out, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if before := outsideCodexBlock(t, out); !strings.Contains(before, other) {
		t.Errorf("the other hook was not kept outside the block:\n%s", out)
	}
	if strings.Contains(string(out), "/old/bin/") || strings.Count(string(out), "policygate --host codex") != 1 {
		t.Errorf("expected only the new registration:\n%s", out)
	}

	removed, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := "model = \"gpt-5\"\n\n" + other + "\n"; string(removed) != want {
		t.Errorf("uninstall = %q, want %q", removed, want)
	}
}

// Codex keys a hook's trust by its position among the [[hooks.PreToolUse]]
// elements, so a reinstall must not move the hooks after the registration.
func TestRewriteCodexConfigReplacesTheRegistrationInPlace(t *testing.T) {
	const after = `[[hooks.PreToolUse]]
matcher = "^mcp__other__tool$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "other-tool --check"`
	old := codexBlock(`[[hooks.PreToolUse]]
matcher = "^Bash$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "/old/bin/policygate --host codex"
`) + "\n" + after + "\n"
	out, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	if !strings.HasSuffix(got, codexBlockEnd+"\n\n"+after+"\n") || strings.Contains(got, "/old/bin/") {
		t.Errorf("the registration did not stay before the other hook:\n%s", got)
	}
}

// codexHook is a [[hooks.PreToolUse]] element running command.
func codexHook(command string) string {
	return "[[hooks.PreToolUse]]\nmatcher = \"^Bash$\"\n\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = " + tomlString(command) + "\n"
}

// Codex records trust and enabled state by group position. Removing the
// registration moves the hooks after it up, so their records must move with
// them rather than each taking over the record of the hook before it.
func TestRewriteCodexConfigRenumbersHookStateOnUninstall(t *testing.T) {
	old := codexHook("first-tool") + "\n" +
		codexBlockStart + "\n" + codexHook("/old/bin/policygate --host codex") + codexBlockEnd + "\n\n" +
		codexHook("later-tool") + `
[hooks.state]

[hooks.state."/home/u/.codex/config.toml:pre_tool_use:0:0"]
trusted_hash = "sha256:first"

[hooks.state."/home/u/.codex/config.toml:pre_tool_use:1:0"]
enabled = false

[hooks.state."/home/u/.codex/config.toml:pre_tool_use:2:0"]
trusted_hash = "sha256:later"

[hooks.state."/home/u/.codex/hooks.json:pre_tool_use:2:0"]
trusted_hash = "sha256:json"
`
	removed, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	want := codexHook("first-tool") + "\n" + codexHook("later-tool") + `
[hooks.state]

[hooks.state."/home/u/.codex/config.toml:pre_tool_use:0:0"]
trusted_hash = "sha256:first"

[hooks.state."/home/u/.codex/config.toml:pre_tool_use:1:0"]
trusted_hash = "sha256:later"

[hooks.state."/home/u/.codex/hooks.json:pre_tool_use:2:0"]
trusted_hash = "sha256:json"
`
	if string(removed) != want {
		t.Errorf("uninstall =\n%s\nwant\n%s", removed, want)
	}

	// Reinstalling keeps every position, so no record changes.
	out, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"/home/u/.codex/config.toml:pre_tool_use:1:0"]
enabled = false`) || !strings.Contains(string(out), `pre_tool_use:2:0"]
trusted_hash = "sha256:later"`) {
		t.Errorf("reinstall changed the records:\n%s", out)
	}
}

func TestRewriteCodexConfigRenumbersWithMultilineSettings(t *testing.T) {
	const settings = "notify = [\n  \"say\", # ignore ] in this comment\n]\n" +
		"[mcp_servers.example]\nargs = [\n  \"first\",\n  \"second\",\n]\n" +
		"[mcp_servers.example.env]\nEXAMPLE = \"\"\"\n[[hooks.PreToolUse]]\n[hooks.state.\"fake\"]\n\"\"\"\n"
	block := codexBlockStart + "\n" + codexHook("/old/bin/policygate --host codex") + codexBlockEnd + "\n"
	state := func(group int, enabled string) string {
		return fmt.Sprintf("\n[hooks.state.%s]\nenabled = %s\n", tomlString(fmt.Sprintf("%s:pre_tool_use:%d:0", testCodexSource, group)), enabled)
	}
	for _, later := range []bool{false, true} {
		input := settings + "\n" + block
		want := settings
		if later {
			hook := "\n" + codexHook("later-tool")
			input += hook + state(1, "true")
			want += hook + state(0, "true")
		}
		input += state(0, "false")
		out, err := rewriteCodexConfig([]byte(input), testIsCodexSource, "", testProgramNames, false)
		if err != nil || strings.TrimRight(string(out), "\n") != strings.TrimRight(want, "\n") {
			t.Errorf("later=%v: uninstall = %q, %v; want %q", later, out, err, want)
		}
	}
}

// An unsupported state form must be kept intact on error, including when
// the removed hook is the final group and its state would otherwise linger.
func TestRewriteCodexConfigRefusesToUninstallWhenItCannotRenumber(t *testing.T) {
	block := codexBlockStart + "\n" + codexHook("/old/bin/policygate --host codex") + codexBlockEnd + "\n"
	for _, following := range []string{"", "\n" + codexHook("later-tool")} {
		inlineState := block + following + "\n[hooks.state]\n\"/home/u/.codex/config.toml:pre_tool_use:0:0\" = { enabled = false }\n"
		if out, err := rewriteCodexConfig([]byte(inlineState), testIsCodexSource, "", testProgramNames, false); err == nil || out != nil {
			t.Errorf("expected an error for a record written inline, got: %s, %v", out, err)
		}
	}
}

// Codex keys hook state by the config path as it found it, without
// resolving links, so a config.toml or ~/.codex kept elsewhere as a link has
// its records under the link's spelling. Each spelling must be renumbered,
// and the write must go to the file the link points at.
func TestUninstallCodexHookThroughSymlink(t *testing.T) {
	cases := []struct {
		name string
		path func(real, fileLink, dirLink string) string // passed as --path
		key  func(real, fileLink, dirLink string) string // keys the records
	}{
		{"resolved key", func(_, f, _ string) string { return f }, func(r, _, _ string) string { return r }},
		{"file link key", func(_, f, _ string) string { return f }, func(_, f, _ string) string { return f }},
		{"directory link key", func(_, _, d string) string { return d }, func(_, _, d string) string { return d }},
		// Which spelling Codex used cannot be told from --path.
		{"file link key, real path", func(r, _, _ string) string { return r }, func(_, f, _ string) string { return f }},
		{"directory link key, real path", func(r, _, _ string) string { return r }, func(_, _, d string) string { return d }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			realDir := filepath.Join(root, "real")
			if err := os.Mkdir(realDir, 0o700); err != nil {
				t.Fatal(err)
			}
			real := filepath.Join(realDir, "config.toml")
			fileLink := filepath.Join(root, "alias.toml")
			dirLink := filepath.Join(root, "linked", "config.toml")
			if err := os.Symlink(real, fileLink); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("cannot create symlink: %v", err)
				}
				t.Fatal(err)
			}
			if err := os.Symlink(realDir, filepath.Dir(dirLink)); err != nil {
				t.Fatal(err)
			}

			source := tc.key(real, fileLink, dirLink) + ":pre_tool_use:"
			state := func(index string) string {
				return "[hooks.state." + tomlString(source+index+":0") + "]\n"
			}
			original := codexBlock(codexHook("/old/bin/policygate --host codex")) + "\n" +
				codexHook("later-tool") + "\n" + state("0") + "enabled = false\n\n" + state("1") + "enabled = true\n"
			if err := os.WriteFile(real, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}
			if code := runUninstallHook([]string{"--host", "codex", "--path", tc.path(real, fileLink, dirLink)}); code != 0 {
				t.Fatalf("uninstall exited with %d", code)
			}
			if got, err := os.Readlink(fileLink); err != nil || got != real {
				t.Fatalf("uninstall changed the file link: %q, %v", got, err)
			}
			got, err := os.ReadFile(real)
			want := "model = \"gpt-5\"\n\n" + codexHook("later-tool") + "\n" + state("0") + "enabled = true\n"
			if err != nil || string(got) != want {
				t.Fatalf("config = %q, %v; want %q", got, err, want)
			}
		})
	}
}

// Unix follows the link before applying .., while Windows normalizes the
// ordinary path first. Both entry points must follow the host's resolution.
func TestUninstallCodexHookThroughLinkFollowedByDotDot(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "a", "b"), filepath.Join(root, "link")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create symlink: %v", err)
		}
		t.Fatal(err)
	}
	read := filepath.Join(root, "a", "config.toml")
	other := filepath.Join(root, "config.toml")
	if runtime.GOOS == "windows" {
		read, other = other, read
	}
	original := codexBlock(codexHook("/old/bin/policygate --host codex"))
	const untouched = "model = \"other\"\n"

	path := filepath.Join(root, "link") + string(filepath.Separator) + ".."
	for _, useEnv := range []bool{false, true} {
		if err := os.WriteFile(read, []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(other, []byte(untouched), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--host", "codex"}
		if useEnv {
			t.Setenv("CODEX_HOME", path)
		} else {
			args = append(args, "--path", path+string(filepath.Separator)+"config.toml")
		}
		if code := runUninstallHook(args); code != 0 {
			t.Fatalf("CODEX_HOME=%v: uninstall exited with %d", useEnv, code)
		}
		if got, err := os.ReadFile(read); err != nil || string(got) != "model = \"gpt-5\"\n" {
			t.Errorf("CODEX_HOME=%v: the file read was not updated: %q, %v", useEnv, got, err)
		}
		if got, err := os.ReadFile(other); err != nil || string(got) != untouched {
			t.Errorf("CODEX_HOME=%v: another file was written: %q, %v", useEnv, got, err)
		}
	}

	t.Setenv("CODEX_HOME", "")
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", path)
	} else {
		t.Setenv("HOME", path)
	}
	got, err := hookConfigPath("codex", false, "")
	if want := filepath.Join(filepath.Dir(read), ".codex", "config.toml"); err != nil || got != want {
		t.Errorf("default Codex path = %q, %v; want %q", got, err, want)
	}
}

func TestInstallCodexHookThroughDanglingSymlink(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CODEX_HOME", home)
	link := filepath.Join(home, "config.toml")
	destination := filepath.Join("dotfiles", "codex.toml")
	if err := os.Symlink(destination, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create symlink: %v", err)
		}
		t.Fatal(err)
	}
	args := []string{"--host", "codex"}
	if code := runInstallHook(append(args, "--dry-run")); code != 0 {
		t.Fatalf("dry run exited with %d", code)
	}
	target := filepath.Join(home, destination)
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("dry run unexpectedly created the link destination: %v", err)
	}
	if code := runInstallHook(args); code != 0 {
		t.Fatalf("install exited with %d", code)
	}
	if got, err := os.Readlink(link); err != nil || got != destination {
		t.Fatalf("install changed the link: %q, %v", got, err)
	}
	if got, err := os.ReadFile(target); err != nil || !strings.Contains(string(got), codexBlockStart) {
		t.Fatalf("install did not write the link destination: %q, %v", got, err)
	}
}

func TestInstallCodexHookRejectsMissingDirectoryAsFile(t *testing.T) {
	target := filepath.Join(t.TempDir(), "missing")
	if code := runInstallHook([]string{"--host", "codex", "--path", target + string(filepath.Separator)}); code == 0 {
		t.Fatal("install unexpectedly accepted a directory path")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("install unexpectedly created the path: %v", err)
	}
}

// Only the first policygate element is the registration. Another tool at the
// top of the block, a policygate registration for another policy, and an
// element written by a binary of another name are all kept.
func TestRewriteCodexConfigOwnsOnlyTheFirstPolicygateElement(t *testing.T) {
	audit := codexHook("/opt/audit --host codex")
	second := codexHook("/bin/policygate --host codex --config /home/u/other.yaml")
	later := codexHook("later-tool")
	old := codexBlock(audit + "\n" + codexHook("/old/bin/policygate --host codex --config /home/u/main.yaml") + "\n" + second + "\n" + later)

	out, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex --config /home/u/main.yaml", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	iAudit, iBlock, iSecond, iLater := strings.Index(got, audit), strings.Index(got, codexBlockStart), strings.Index(got, second), strings.Index(got, later)
	if iAudit < 0 || iSecond < 0 || iLater < 0 || strings.Contains(got, "/old/bin/") || iAudit >= iBlock || iBlock >= iSecond || iSecond >= iLater {
		t.Errorf("expected the other elements kept in their positions:\n%s", got)
	}
	if lookalikes := codexLookalikes([]byte(old), testProgramNames); !slices.Equal(lookalikes, []string{"/opt/audit --host codex"}) {
		t.Errorf("codexLookalikes() = %q", lookalikes)
	}

	removed, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := "model = \"gpt-5\"\n\n" + audit + "\n" + second + "\n" + later; string(removed) != want {
		t.Errorf("uninstall =\n%s\nwant\n%s", removed, want)
	}

	// Keep the markers available to the original binary when no managed
	// registration can be identified.
	renamed := codexBlock("# registered by pg-custom\n" + codexHook("/opt/pg-custom --host codex"))
	for _, install := range []bool{false, true} {
		out, err := rewriteCodexConfig([]byte(renamed), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, install)
		if err == nil || out != nil || !strings.Contains(err.Error(), "use the binary that registered it") {
			t.Errorf("install=%v: expected to leave the unrecognized block intact, got %q, %v", install, out, err)
		}
	}
	out, err = rewriteCodexConfig([]byte(renamed), testIsCodexSource, "", []string{"pg-custom"}, false)
	if err != nil || strings.Contains(string(out), "pg-custom --host") {
		t.Errorf("uninstall with original binary = %q, %v", out, err)
	}
}

// A hook that only passes a policygate path to another program is not a
// registration, wherever it sits.
func TestRewriteCodexConfigKeepsAHookThatOnlyMentionsPolicygate(t *testing.T) {
	const echo = `[[hooks.PreToolUse]]
matcher = "^Bash$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "/bin/echo /old/bin/policygate --host codex"`
	old := codexBlock(`[[hooks.PreToolUse]]
matcher = "^Bash$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "/old/bin/policygate --host codex"

` + echo + "\n")
	for _, install := range []bool{true, false} {
		out, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, install)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), echo) || strings.Contains(string(out), `command = "/old/bin/policygate`) {
			t.Errorf("install=%v: expected the echo hook kept and the registration replaced:\n%s", install, out)
		}
	}
}

// hooks = [{...}] is the same structure as [[hooks.PreToolUse.hooks]].
func TestRewriteCodexConfigReadsInlineHookTables(t *testing.T) {
	old := codexBlock(`[[hooks.PreToolUse]]
matcher = "^Bash$"
hooks = [ { type = "command", command = "/old/bin/policygate --host codex", timeout = 30 } ] # inline
`)
	out, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(out); strings.Contains(got, "/old/bin/") || strings.Count(got, "[[hooks.PreToolUse]]") != 1 {
		t.Errorf("the inline registration was not replaced:\n%s", got)
	}
	removed, err := rewriteCodexConfig([]byte(old), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(removed) != "model = \"gpt-5\"\n" {
		t.Errorf("uninstall left the inline registration: %q", removed)
	}

	mixed := codexBlock(`[[hooks.PreToolUse]]
hooks = [{ command = "/old/bin/policygate --host codex" }, { command = "other-tool --check" }]
`)
	if out, err := rewriteCodexConfig([]byte(mixed), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true); err == nil {
		t.Errorf("expected an error for another inline hook under the registration, got:\n%s", out)
	}
	nested := codexBlock(`[[hooks.PreToolUse]]
hooks = [{ command = "/old/bin/policygate --host codex", env = { A = "1" } }]
`)
	if out, err := rewriteCodexConfig([]byte(nested), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true); err == nil {
		t.Errorf("expected an error for a nested inline table, got:\n%s", out)
	}
}

// When the block cannot be read far enough to tell what is policygate's, the
// file is left alone rather than rewritten on a guess.
func TestRewriteCodexConfigRefusesABlockItCannotRead(t *testing.T) {
	const registration = `[[hooks.PreToolUse]]
matcher = "^Bash$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "/old/bin/policygate --host codex"
`
	cases := map[string]string{
		"another hook under the registration": registration + `
[[hooks.PreToolUse.hooks]]
type = "command"
command = "other-tool --check"
`,
		"an unknown table under the registration": registration + `
[hooks.PreToolUse.extra]
x = 1
`,
		"an unterminated string": registration + `
[notes]
text = """
[[hooks.PreToolUse]]
`,
		"an unterminated array": registration + `
[lists]
values = [
  ["a"]
`,
		"a bracketed line that is not a header": registration + "[not a header\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			for _, install := range []bool{true, false} {
				if out, err := rewriteCodexConfig([]byte(codexBlock(body)), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, install); err == nil {
					t.Errorf("install=%v: expected an error, got:\n%s", install, out)
				}
			}
		})
	}
}

// A half-deleted block would otherwise be silently appended to, leaving two
// partial registrations.
func TestRewriteCodexConfigRejectsAnUnterminatedBlock(t *testing.T) {
	original := []byte(codexBlockStart + "\n[[hooks.PreToolUse]]\n")
	if _, err := rewriteCodexConfig(original, testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true); err == nil {
		t.Error("expected an error for a block without its terminator")
	}
}

func TestRewriteCodexConfigIgnoresMarkersInMultilineString(t *testing.T) {
	original := []byte("[mcp_servers.example.env]\nEXAMPLE = \"\"\"\n" +
		codexBlockStart + "\n" + codexHook("/old/bin/policygate --host codex") + codexBlockEnd + "\n\"\"\"\n")
	command := "/bin/policygate --host codex"
	out, err := rewriteCodexConfig(original, testIsCodexSource, command, testProgramNames, true)
	if err != nil || !bytes.Equal(out, append(bytes.Clone(original), []byte("\n"+codexRegistrationBlock(command, "\n")+"\n")...)) {
		t.Fatalf("install = %q, %v; want original content plus a separate managed block", out, err)
	}
	removed, err := rewriteCodexConfig(out, testIsCodexSource, command, testProgramNames, false)
	if err != nil || !bytes.Equal(removed, original) {
		t.Fatalf("uninstall = %q, %v; want %q", removed, err, original)
	}
}

func TestRewriteCodexConfigRefusesToAppendToStaticHookSettings(t *testing.T) {
	for _, original := range []string{
		"[hooks]\nPreToolUse = []\n",
		"hooks.PreToolUse = []\n",
		"hooks = { Stop = [] }\n",
		"[hooks.PreToolUse]\n",
		"[hooks.PreToolUse.x]\ny = 1\n",
		"[hooks]\nPreToolUse.x = 1\n",
		"hooks.PreToolUse.x = 1\n",
	} {
		out, err := rewriteCodexConfig([]byte(original), testIsCodexSource, "/bin/policygate --host codex", testProgramNames, true)
		if err == nil || out != nil {
			t.Errorf("install with %q = %q, %v; want no rewrite", original, out, err)
		}
	}
}

func TestRewriteCodexConfigKeepsCRLF(t *testing.T) {
	const command = "/bin/policygate --host codex"
	crlf := func(text string) []byte { return []byte(strings.ReplaceAll(text, "\n", "\r\n")) }
	existing := codexBlock(codexHook("/old/bin/policygate --host codex")) + "\n" +
		codexHook("later-tool") + "\n[hooks.state." + tomlString(testCodexSource+":pre_tool_use:1:0") + "]\nenabled = true\n"
	wantInstall := crlf("model = \"gpt-5\"\n\n" + codexRegistrationBlock(command, "\n") + "\n\n" +
		codexHook("later-tool") + "\n[hooks.state." + tomlString(testCodexSource+":pre_tool_use:1:0") + "]\nenabled = true\n")
	out, err := rewriteCodexConfig(crlf(existing), testIsCodexSource, command, testProgramNames, true)
	if err != nil || !bytes.Equal(out, wantInstall) {
		t.Fatalf("reinstall = %q, %v; want %q", out, err, wantInstall)
	}
	again, err := rewriteCodexConfig(out, testIsCodexSource, command, testProgramNames, true)
	if err != nil || !bytes.Equal(again, out) {
		t.Fatalf("second reinstall changed the CRLF file: %q, %v", again, err)
	}
	removed, err := rewriteCodexConfig(out, testIsCodexSource, command, testProgramNames, false)
	wantRemoved := crlf("model = \"gpt-5\"\n\n" + codexHook("later-tool") +
		"\n[hooks.state." + tomlString(testCodexSource+":pre_tool_use:0:0") + "]\nenabled = true\n")
	if err != nil || !bytes.Equal(removed, wantRemoved) {
		t.Fatalf("uninstall = %q, %v; want %q", removed, err, wantRemoved)
	}

	first, err := rewriteCodexConfig(crlf("model = \"gpt-5\"\n"), testIsCodexSource, command, testProgramNames, true)
	wantFirst := crlf("model = \"gpt-5\"\n\n" + codexRegistrationBlock(command, "\n") + "\n")
	if err != nil || !bytes.Equal(first, wantFirst) {
		t.Fatalf("first install = %q, %v; want %q", first, err, wantFirst)
	}
}

func TestTomlStringEscapes(t *testing.T) {
	if got := tomlString(`C:\bin\policygate.exe --host codex`); got != `"C:\\bin\\policygate.exe --host codex"` {
		t.Errorf("tomlString() = %s", got)
	}
	if got := tomlString(`say "hi"`); got != `"say \"hi\""` {
		t.Errorf("tomlString() = %s", got)
	}
}

// A Windows path does not survive being written as os.Executable spells it:
// "D:\bin\policygate.exe" reads \b as a backspace inside a JSON string, and a
// host that runs the command through a shell drops each backslash as an escape.
// Reported from a real Windows registration, where only the forward-slash form
// worked.
func TestHookCommandWritesForwardSlashes(t *testing.T) {
	got := hookCommand(`D:\bin\policygate.exe`, "claude", "")
	if strings.Contains(got, `\`) {
		t.Errorf("hookCommand() = %q, want no backslash", got)
	}
	if got != "D:/bin/policygate.exe --host claude" {
		t.Errorf("hookCommand() = %q", got)
	}
}

// Naming the policy file through the environment needs /usr/bin/env, which
// Windows does not have: Codex fails to start the command and - measured on
// Windows 11 - runs the guarded command anyway, with no sign the gate never
// ran. --config removes the wrapper, so the registration works everywhere.
func TestHookCommandCarriesAConfigPath(t *testing.T) {
	got := hookCommand(`D:\bin\policygate.exe`, "codex", `C:\Users\x\.policygate\codex.yaml`)
	want := "D:/bin/policygate.exe --host codex --config C:/Users/x/.policygate/codex.yaml"
	if got != want {
		t.Errorf("hookCommand() = %q, want %q", got, want)
	}
	if strings.Contains(got, "/usr/bin/env") {
		t.Errorf("hookCommand() = %q, want no wrapper", got)
	}

	// A registration naming a policy file must still be recognized, or a second
	// install appends a duplicate.
	if !namesPolicygate(got, hookProgramNames(`D:\bin\policygate.exe`)) {
		t.Errorf("namesPolicygate(%q) = false, want true", got)
	}

	// A path with a space is quoted, and the flag survives the quoting. The
	// quote character differs by platform, so assert that the value is quoted
	// rather than which quote was used - pinning one makes the test pass on
	// the platform it was written on and fail on the other.
	spaced := hookCommand("/usr/local/bin/policygate", "claude", "/Users/a b/policy.yaml")
	_, value, ok := strings.Cut(spaced, "--config ")
	if !ok {
		t.Fatalf("hookCommand() = %q, want a --config flag", spaced)
	}
	if value == "" || (value[0] != '\'' && value[0] != '"') {
		t.Errorf("hookCommand() = %q, want the policy path quoted so it stays one argument", spaced)
	}
	if !strings.Contains(value, "a b") {
		t.Errorf("hookCommand() = %q, want the path itself preserved", spaced)
	}
}

// The forward-slash form has to round-trip: a registration this command wrote
// must still be recognized, or install stops being idempotent on Windows.
func TestWindowsRegistrationRoundTrips(t *testing.T) {
	const exe = `D:\bin\policygate.exe`
	command := hookCommand(exe, "claude", "")
	names := hookProgramNames(exe)

	if !namesPolicygate(command, names) {
		t.Fatalf("namesPolicygate(%q) = false, want true", command)
	}

	once, err := rewriteClaudeSettings(nil, command, names, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(once), `\\`) {
		t.Errorf("settings carry an escaped backslash: %s", once)
	}
	twice, err := rewriteClaudeSettings(once, command, names, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(once) != string(twice) {
		t.Errorf("a second install on Windows changed the file:\n%s\n---\n%s", once, twice)
	}

	toml, err := rewriteCodexConfig(nil, testIsCodexSource, hookCommand(exe, "codex", ""), testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(toml), `\`) {
		t.Errorf("codex block carries a backslash: %s", toml)
	}
}

// A backslash is a legal character in a Unix filename, so only a path spelled
// the Windows way may be rewritten.
func TestHookPathSeparatorsLeavesUnixPathsAlone(t *testing.T) {
	cases := []struct{ in, want string }{
		{`D:\bin\policygate.exe`, "D:/bin/policygate.exe"},
		{`c:\Program Files\policygate.exe`, "c:/Program Files/policygate.exe"},
		{`\\server\share\policygate.exe`, "//server/share/policygate.exe"},
		{"/usr/local/bin/policygate", "/usr/local/bin/policygate"},
		{`/home/user/we\ird/policygate`, `/home/user/we\ird/policygate`},
		{"relative/policygate", "relative/policygate"},
	}
	for _, tc := range cases {
		if got := hookPathSeparators(tc.in); got != tc.want {
			t.Errorf("hookPathSeparators(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Rules and registration are upgraded by separate commands, and only the rules
// announce themselves. A settings file written before the PowerShell matcher
// existed keeps working and reports nothing while every PowerShell command goes
// past unexamined - found on a machine whose rules were already current, which
// listed ~/.ssh without a prompt.
func TestInspectClaudeRegistrationFindsAStaleMatcherSet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	// What install-hook wrote before PowerShell was added.
	const stale = `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/bin/policygate --host claude"}]}]}}`
	if err := os.WriteFile(path, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}

	reg := inspectClaudeRegistration(path, testProgramNames)
	if !reg.exists {
		t.Fatal("the settings file was not read")
	}
	if len(reg.matchers) != 1 || reg.matchers[0] != "Bash" {
		t.Fatalf("matchers = %v, want just Bash", reg.matchers)
	}
	// Derived from claudeMatchers rather than written out, so adding a tool to
	// the registration does not break a test that is about staleness.
	var want []string
	for _, m := range claudeMatchers {
		if m != "Bash" {
			want = append(want, m)
		}
	}
	missing := reg.missing()
	if !slices.Equal(missing, want) {
		t.Errorf("missing() = %v, want %v", missing, want)
	}
}

func TestInspectClaudeRegistrationIsQuietWhenCurrent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	current, err := rewriteClaudeSettings(nil, "/bin/policygate --host claude", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, current, 0o600); err != nil {
		t.Fatal(err)
	}

	if missing := inspectClaudeRegistration(path, testProgramNames).missing(); len(missing) != 0 {
		t.Errorf("missing() = %v, want none for a registration just written", missing)
	}
}

// A file that registers other hooks but not policygate is a host this user has
// not set up. Reporting it as incomplete would be noise.
func TestInspectClaudeRegistrationIgnoresUnrelatedHooks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	const other = `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/usr/local/bin/other-tool"}]}]}}`
	if err := os.WriteFile(path, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}

	reg := inspectClaudeRegistration(path, testProgramNames)
	if len(reg.matchers) != 0 || len(reg.missing()) != 0 {
		t.Errorf("matchers = %v, missing = %v, want both empty", reg.matchers, reg.missing())
	}
}

// A hook may carry fields this program knows nothing about - a timeout, args,
// an async flag. Decoding a group into a struct and re-encoding it drops every
// one of them, which would mean installing policygate beside another tool
// quietly broke that tool's configuration.
func TestRewriteClaudeSettingsPreservesUnknownFieldsOnOtherHooks(t *testing.T) {
	original := []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","description":"team hooks","hooks":[` +
		`{"type":"command","command":"/usr/local/bin/other-tool","timeout":30,"async":true,"args":["--strict"]}` +
		`]}]}}`)

	// Installing beside it appends to the same group, which re-encodes it;
	// uninstalling removes policygate from that group and re-encodes it again.
	installed, err := rewriteClaudeSettings(original, "/bin/policygate --host claude", testProgramNames, true)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := rewriteClaudeSettings(installed, "/bin/policygate --host claude", testProgramNames, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range []struct {
		name string
		out  []byte
	}{{"install", installed}, {"uninstall", removed}} {
		neighbour := findHookEntry(t, stage.out, "/usr/local/bin/other-tool")
		for field, want := range map[string]any{
			"timeout": float64(30),
			"async":   true,
		} {
			if got := neighbour[field]; got != want {
				t.Errorf("%s: neighbouring hook lost %q: got %v, want %v", stage.name, field, got, want)
			}
		}
		args, _ := neighbour["args"].([]any)
		if len(args) != 1 || args[0] != "--strict" {
			t.Errorf("%s: neighbouring hook lost its args: %v", stage.name, neighbour["args"])
		}
		// A field on the group itself has to survive too.
		if !strings.Contains(string(stage.out), "team hooks") {
			t.Errorf("%s: the group lost its description: %s", stage.name, stage.out)
		}
	}
	if strings.Contains(string(removed), "policygate") {
		t.Errorf("the registration survived uninstall: %s", removed)
	}
}

// findHookEntry returns the PreToolUse hook whose command is want.
func findHookEntry(t *testing.T, settings []byte, want string) map[string]any {
	t.Helper()
	var parsed struct {
		Hooks struct {
			PreToolUse []struct {
				Hooks []map[string]any `json:"hooks"`
			} `json:"PreToolUse"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(settings, &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, settings)
	}
	for _, group := range parsed.Hooks.PreToolUse {
		for _, entry := range group.Hooks {
			if entry["command"] == want {
				return entry
			}
		}
	}
	t.Fatalf("no hook with command %q in %s", want, settings)
	return nil
}

// Codex reads config.toml from CODEX_HOME when it is set. Registering in
// ~/.codex instead would leave the hook silently unregistered.
func TestHookConfigPathFollowsCodexHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CODEX_HOME", home)
	resolved, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	got, err := hookConfigPath("codex", false, "")
	if err != nil || got != filepath.Join(resolved, "config.toml") {
		t.Errorf("hookConfigPath(codex) = %q, %v; want config.toml in CODEX_HOME", got, err)
	}

	// --path still wins.
	if got, err := hookConfigPath("codex", false, "/elsewhere/config.toml"); err != nil || got != "/elsewhere/config.toml" {
		t.Errorf("hookConfigPath(codex, --path) = %q, %v", got, err)
	}

	// Codex refuses a CODEX_HOME that is not a directory, so falling back to
	// ~/.codex would register where Codex never looks.
	for _, bad := range []string{filepath.Join(home, "missing"), filepath.Join(home, "config.toml")} {
		if err := os.WriteFile(filepath.Join(home, "config.toml"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CODEX_HOME", bad)
		if got, err := hookConfigPath("codex", false, ""); err == nil {
			t.Errorf("CODEX_HOME=%s: hookConfigPath(codex) = %q, want an error", bad, got)
		}
	}

	t.Setenv("CODEX_HOME", "")
	got, err = hookConfigPath("codex", false, "")
	if err != nil || filepath.Base(filepath.Dir(got)) != ".codex" {
		t.Errorf("hookConfigPath(codex) without CODEX_HOME = %q, %v; want ~/.codex/config.toml", got, err)
	}
}

// The project settings file is shared and committed, and the registration
// carries this machine's absolute path to the binary. Writing there publishes a
// local path and hands teammates a hook pointing at a binary they do not have.
func TestHookConfigPathDefaultsToTheLocalSettingsFile(t *testing.T) {
	got, err := hookConfigPath("claude", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "settings.local.json" {
		t.Errorf("hookConfigPath(claude) = %q, want the local settings file", got)
	}

	// --user names the user-level file, which is not shared.
	got, err = hookConfigPath("claude", true, "")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "settings.json" {
		t.Errorf("hookConfigPath(claude, user) = %q, want ~/.claude/settings.json", got)
	}
}

// A --config naming a file that will not load is not a hole - enforce mode
// denies rather than falling back to the defaults - but the user otherwise
// discovers it one rejected command at a time. Saying so once at registration
// is cheaper than that.
func TestWarnAboutPolicyFile(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent.yaml")
	broken := filepath.Join(dir, "broken.yaml")
	if err := os.WriteFile(broken, []byte("deny: [oops\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := filepath.Join(dir, "valid.yaml")
	if err := os.WriteFile(valid, []byte("config_version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		policy string
		warn   bool
	}{
		{"no policy named", "", false},
		{"missing file", missing, true},
		{"unparseable file", broken, true},
		{"valid file", valid, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := policyFileWarning(tc.policy); (got != "") != tc.warn {
				t.Errorf("policyFileWarning(%q) = %q, want warning: %v", tc.policy, got, tc.warn)
			}
		})
	}
}

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/nobuo-miura/policyapprovalgate/internal/paths"
	"github.com/nobuo-miura/policyapprovalgate/internal/rules"
	"github.com/nobuo-miura/policyapprovalgate/internal/shellparse"
)

// Registering the hook by hand means reading the binary's absolute path out of
// an install script and pasting it into JSON or TOML, with a ~ that only
// expands when the host happens to run the command through a shell. Resolving
// the path here removes that whole class of mistake, and it is the only way to
// stay correct across install locations: Homebrew's prefix differs by platform,
// and ~/.policygate/bin differs again.

const (
	// codexBlockStart and codexBlockEnd delimit the registration this command
	// manages. Owning a marked region keeps install idempotent and uninstall
	// exact without parsing the user's TOML, which would mean pulling in a
	// dependency and re-emitting a file written by hand.
	codexBlockStart = "# >>> policygate hook (managed by `policygate install-hook`) >>>"
	codexBlockEnd   = "# <<< policygate hook <<<"
)

func runInstallHook(args []string) int { return runHookRegistration(args, true) }

func runUninstallHook(args []string) int { return runHookRegistration(args, false) }

func runHookRegistration(args []string, install bool) int {
	name := "uninstall-hook"
	if install {
		name = "install-hook"
	}

	var host, override, policy string
	dryRun, user := false, false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		value := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		var ok bool
		switch {
		case arg == "--host":
			if host, ok = value(); !ok {
				return usageErrorf(name, "--host requires a value")
			}
		case strings.HasPrefix(arg, "--host="):
			host = strings.TrimPrefix(arg, "--host=")
		case arg == "--path":
			if override, ok = value(); !ok {
				return usageErrorf(name, "--path requires a value")
			}
		case strings.HasPrefix(arg, "--path="):
			override = strings.TrimPrefix(arg, "--path=")
		case arg == "--config":
			if policy, ok = value(); !ok {
				return usageErrorf(name, "--config requires a value")
			}
		case strings.HasPrefix(arg, "--config="):
			policy = strings.TrimPrefix(arg, "--config=")
		case arg == "--dry-run":
			dryRun = true
		case arg == "--user":
			user = true
		default:
			return usageErrorf(name, "unknown argument %q", arg)
		}
	}

	host = strings.ToLower(host)
	if host != "claude" && host != "codex" {
		return usageErrorf(name, "--host must be claude or codex")
	}
	if user && host != "claude" {
		return usageErrorf(name, "--user applies to --host claude only")
	}

	target, err := hookConfigPath(host, user, override)
	if err != nil {
		fmt.Fprintf(os.Stderr, "policygate %s: %v\n", name, err)
		return 1
	}

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "policygate %s: resolve own path: %v\n", name, err)
		return 1
	}
	command := hookCommand(exe, host, policy)
	programNames := hookProgramNames(exe)
	if install {
		warnAboutPolicyFile(name, policy)
	}

	var original []byte
	var isSource func(string) bool
	if host == "codex" {
		if os.IsPathSeparator(target[len(target)-1]) {
			fmt.Fprintf(os.Stderr, "policygate %s: %s must name a config file\n", name, target)
			return 1
		}
		target, err = resolveCodexPath(target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "policygate %s: %v\n", name, err)
			return 1
		}
		original, isSource, err = readCodexConfig(target)
	} else {
		original, err = os.ReadFile(target)
	}
	switch {
	case err == nil:
	case os.IsNotExist(err):
		original = nil
		if !install {
			fmt.Printf("policygate %s: %s does not exist, nothing to remove\n", name, target)
			return 0
		}
	default:
		fmt.Fprintf(os.Stderr, "policygate %s: read %s: %v\n", name, target, err)
		return 1
	}

	var updated []byte
	if host == "claude" {
		updated, err = rewriteClaudeSettings(original, command, programNames, install)
	} else {
		updated, err = rewriteCodexConfig(original, isSource, command, programNames, install)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "policygate %s: %s: %v\n", name, target, err)
		return 1
	}
	if host == "codex" {
		for _, lookalike := range codexLookalikes(original, programNames) {
			fmt.Printf("policygate %s: kept %q, which may be an older registration by a binary of another name; review it in the config file\n", name, lookalike)
		}
	}

	if bytes.Equal(original, updated) {
		fmt.Printf("policygate %s: %s is already up to date\n", name, target)
		// Re-running this is how someone checks after an upgrade, and "up to
		// date" on its own does not say what that covers.
		if install && host == "claude" {
			fmt.Printf("policygate %s: examining %s\n", name, strings.Join(claudeMatchers, ", "))
			// This is the branch someone lands on when they re-run to check,
			// which is exactly when a forgotten registration in the other
			// scope needs saying.
			reportOtherClaudeScope(name, target, override, programNames)
		}
		return 0
	}
	if dryRun {
		fmt.Printf("policygate %s: would write %s:\n\n%s", name, target, updated)
		return 0
	}

	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "policygate %s: create directory: %v\n", name, err)
		return 1
	}
	if original != nil {
		backup, err := writeConfigBackup(target, original)
		if err != nil {
			fmt.Fprintf(os.Stderr, "policygate %s: write backup: %v\n", name, err)
			return 1
		}
		fmt.Printf("policygate %s: backed up %s to %s\n", name, target, backup)
	}
	if err := writeHookConfig(target, updated); err != nil {
		fmt.Fprintf(os.Stderr, "policygate %s: write %s: %v\n", name, target, err)
		return 1
	}

	if install {
		fmt.Printf("policygate install-hook: registered %s in %s\n", command, target)
		switch host {
		case "claude":
			// Which tools were registered is the thing worth confirming: a
			// registration that is missing one is indistinguishable from a
			// complete one until something goes past unexamined. Naming them
			// also makes an upgrade that adds a tool visible at the moment the
			// user re-runs this.
			fmt.Printf("policygate install-hook: examining %s\n", strings.Join(claudeMatchers, ", "))
			reportOtherClaudeScope(name, target, override, programNames)
		case "codex":
			fmt.Println("policygate install-hook: run /hooks in Codex and trust the definition, or the hook is skipped")
		}
	} else {
		fmt.Printf("policygate uninstall-hook: removed the policygate hook from %s\n", target)
	}
	return 0
}

// warnAboutPolicyFile reports a --config that will not load.
//
// The path is recorded as given; nothing here reads it at registration time.
// An unreadable policy is not a hole - enforce mode denies the call rather than
// falling back to the defaults - but the user finds that out one command at a
// time, from a host reporting that everything is rejected. Saying so once, here,
// is cheaper than that.
func warnAboutPolicyFile(name, policy string) {
	if warning := policyFileWarning(policy); warning != "" {
		fmt.Fprintf(os.Stderr, "policygate %s: warning: %s\n", name, warning)
	}
}

// policyFileWarning returns the complaint about a --config value, or "".
func policyFileWarning(policy string) string {
	if policy == "" {
		return ""
	}
	if _, err := os.Stat(policy); err != nil {
		return fmt.Sprintf("%s does not exist yet; until it does, enforce mode denies every command this hook sees", policy)
	}
	if _, err := rules.Load(policy); err != nil {
		return fmt.Sprintf("%s cannot be loaded (%v); until it can, enforce mode denies every command this hook sees", policy, err)
	}
	return ""
}

func usageErrorf(name, format string, a ...any) int {
	fmt.Fprintf(os.Stderr, "policygate %s: %s\n", name, fmt.Sprintf(format, a...))
	usage(os.Stderr)
	return 2
}

// codexConfigPath returns the config file Codex reads: config.toml in
// CODEX_HOME when that is set, as Codex does, and in ~/.codex otherwise.
// Registering in ~/.codex while Codex reads another directory would leave the
// hook unregistered with nothing to say so. Like Codex, a CODEX_HOME that is
// not an existing directory is an error rather than a reason to fall back.
func codexConfigPath() (string, error) {
	if dir := os.Getenv("CODEX_HOME"); dir != "" {
		resolved, err := resolveCodexPath(dir)
		if err != nil {
			return "", fmt.Errorf("CODEX_HOME: %w", err)
		}
		info, err := os.Stat(resolved)
		if err != nil {
			return "", fmt.Errorf("CODEX_HOME: %w", err)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("CODEX_HOME %s is not a directory", dir)
		}
		return filepath.Join(resolved, "config.toml"), nil
	}
	home := paths.Home()
	if home == "" {
		return "", fmt.Errorf("resolve home dir")
	}
	resolved, err := resolveCodexPath(home)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolved, ".codex", "config.toml"), nil
}

// hookConfigPath resolves the file a host reads its hook registrations from.
func hookConfigPath(host string, user bool, override string) (string, error) {
	if override != "" {
		return override, nil
	}
	if host == "codex" {
		return codexConfigPath()
	}
	home := paths.Home()
	if home == "" {
		return "", fmt.Errorf("resolve home dir")
	}
	switch {
	case user:
		return filepath.Join(home, ".claude", "settings.json"), nil
	default:
		cwd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve working directory: %w", err)
		}
		// settings.local.json rather than settings.json: the registration
		// carries this machine's absolute path to the binary, and
		// settings.json is the project file Claude Code expects to be shared
		// and committed. Writing there publishes a local path - the user's
		// name among it - and hands every teammate a hook pointing at a
		// binary they do not have.
		return filepath.Join(cwd, ".claude", "settings.local.json"), nil
	}
}

// hookCommand builds the command a host runs. The path is quoted only when it
// has to be, because hosts display this string for the user to approve and an
// unnecessarily quoted path reads as suspicious.
//
// A Windows path is rewritten with forward slashes, because it does not survive
// the trip to the host as os.Executable spells it: inside a JSON string
// "D:\bin\policygate.exe" reads \b as a backspace, and a host that hands the
// command to a shell sees each backslash as an escape and drops it. Windows
// accepts forward slashes as separators, so the rewritten path still runs.
// A policy file is named with --config rather than through the environment.
// The alternative wraps the binary in /usr/bin/env, which Windows does not
// have: Codex spawns the command directly and the hook never starts. A hook
// that fails to start does not stop the tool call, so the command runs against
// a gate that was never consulted; measured on Codex CLI 0.147.0 under Windows
// 11, nothing reached the audit log.
func hookCommand(exe, host, policy string) string {
	command := quoteHookPath(hookPathSeparators(exe)) + " --host " + host
	if policy != "" {
		command += " --config " + quoteHookPath(hookPathSeparators(policy))
	}
	return command
}

// hookPathSeparators normalizes the separators of a Windows path.
//
// It keys off how the path is spelled rather than the host OS, for two reasons:
// a backslash is a legal character in a Unix filename and must survive, and
// deciding by spelling keeps the Windows behaviour reachable from a test on any
// platform.
func hookPathSeparators(p string) string {
	if !isWindowsPath(p) {
		return p
	}
	return strings.ReplaceAll(p, `\`, "/")
}

func isWindowsPath(p string) bool {
	if strings.HasPrefix(p, `\\`) {
		return true // UNC
	}
	if len(p) < 2 || p[1] != ':' {
		return false
	}
	c := p[0] | 0x20 // fold to lower case
	return c >= 'a' && c <= 'z'
}

// quoteHookPath quotes a path the shell would not read as one plain word: one
// with spaces, and one with characters such as = that make an unquoted first
// word an assignment rather than the program.
func quoteHookPath(p string) string {
	if !needsShellQuoting(p) {
		return p
	}
	if runtime.GOOS == "windows" {
		return `"` + p + `"`
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

func needsShellQuoting(p string) bool {
	for _, c := range p {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("/._-+:,@", c):
		default:
			return true
		}
	}
	return false
}

// namesPolicygate reports whether a registered command runs this program,
// whatever path it was installed to. Matching the program name rather than the
// current executable keeps install idempotent after an upgrade moves the
// binary, and lets uninstall clean up a registration an older version wrote.
//
// The command is read as the shell reads it, and the program is the word the
// shell would run once transparent wrappers are removed, because the
// documented way to give each host its own policy puts the binary behind env:
//
//	/usr/bin/env POLICYGATE_CONFIG=/path/claude.yaml /path/policygate --host claude
//
// A match also requires the --host flag that every registration this program
// writes carries, immediately after the program. Recognizing the name alone,
// or the name anywhere in the command, would make
// `echo /tmp/policygate --host codex` look like a registration, and uninstall
// would delete somebody else's hook. Erring toward leaving a stranger's
// configuration alone is worth the occasional duplicate.
func namesPolicygate(command string, programNames []string) bool {
	program, ok := hookProgram(command)
	if !ok {
		return false
	}
	for _, name := range programNames {
		if program == name {
			return true
		}
	}
	return false
}

// hookProgram returns the lower-cased base name of the program a hook command
// runs, and whether that program is given --host immediately after it, as
// every registration this program writes does.
func hookProgram(command string) (string, bool) {
	cmds, err := shellparse.Parse(command)
	if err != nil || len(cmds) != 1 {
		return "", false
	}
	cmd := shellparse.Unwrap(cmds[0])
	if len(cmd.Argv) < 2 || len(cmd.ArgvRaw) != len(cmd.Argv) || !isHostFlag(cmd.Argv[1]) {
		return "", false
	}
	// The raw word keeps the backslashes of a Windows path, which the shell
	// would read as escapes.
	return programBase(unquoteWord(cmd.ArgvRaw[0])), true
}

// unquoteWord removes one pair of quotes enclosing a whole word.
func unquoteWord(word string) string {
	if len(word) >= 2 && (word[0] == '"' || word[0] == '\'') && word[len(word)-1] == word[0] {
		return word[1 : len(word)-1]
	}
	return word
}

func isHostFlag(token string) bool {
	return token == "--host" || strings.HasPrefix(token, "--host=")
}

// programBase returns the last element of a path token, honouring both
// separators whatever the local one is. A project's .claude/settings.json is
// often committed and shared, so a registration written on Windows has to be
// recognized on a machine whose filepath package treats a backslash as an
// ordinary character.
func programBase(token string) string {
	if i := strings.LastIndexAny(token, `/\`); i >= 0 {
		token = token[i+1:]
	}
	return strings.ToLower(token)
}

// hookProgramNames lists the basenames that identify a policygate registration.
//
// The canonical names come first so a registration written by a differently
// named copy is still recognized, and the running binary's own name is added so
// install stays idempotent when the binary has been renamed - otherwise a
// second run appends a duplicate instead of replacing what it wrote.
func hookProgramNames(exe string) []string {
	names := []string{"policygate", "policygate.exe"}
	base := programBase(exe)
	if base != "" && base != "." && base != names[0] && base != names[1] {
		names = append(names, base)
	}
	return names
}

// writeHookConfig replaces target atomically, keeping the mode of a file that
// already exists. A project's .claude/settings.json is often committed, so its
// permissions belong to the user rather than to this command.
func writeHookConfig(target string, data []byte) error {
	mode := os.FileMode(0o600)
	if info, err := os.Stat(target); err == nil {
		mode = info.Mode().Perm()
	}
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".policygate-hook-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, target)
}

// --- Claude Code: JSON ---

// claudeHookEntry is the shape this program writes. It is deliberately not the
// shape it reads: a hook may carry fields this program knows nothing about.
type claudeHookEntry struct {
	Type    string `json:"type"`
	Command string `json:"command"`
}

// claudeGroup is one matcher group, held as an ordered object so a rewrite
// carries through everything it does not own.
//
// Decoding a group into a struct and re-encoding it silently drops every field
// the struct lacks. A neighbouring hook's timeout, args, or async setting would
// disappear the moment policygate was installed beside it - a tool that edits
// someone else's configuration has no business quietly discarding parts of it,
// and the documentation promises the opposite.
type claudeGroup struct {
	object  *orderedObject
	matcher string
	hooks   []json.RawMessage
}

func parseClaudeGroup(raw json.RawMessage) (*claudeGroup, bool) {
	object, err := parseOrderedObject(raw)
	if err != nil {
		return nil, false
	}
	group := &claudeGroup{object: object}
	if value, ok := object.get("matcher"); ok {
		if err := json.Unmarshal(value, &group.matcher); err != nil {
			return nil, false
		}
	}
	if value, ok := object.get("hooks"); ok {
		if err := json.Unmarshal(value, &group.hooks); err != nil {
			return nil, false
		}
	}
	return group, true
}

func (g *claudeGroup) encode() (json.RawMessage, error) {
	hooks, err := json.Marshal(g.hooks)
	if err != nil {
		return nil, err
	}
	g.object.set("hooks", hooks)
	return g.object.MarshalJSON()
}

// commandOfHookEntry reads just the command out of an entry, leaving the rest
// of it untouched.
func commandOfHookEntry(raw json.RawMessage) string {
	var entry struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(raw, &entry); err != nil {
		return ""
	}
	return entry.Command
}

// rewriteClaudeSettings adds or removes the policygate PreToolUse hook. Every
// key it does not own is carried through as raw JSON, so unrelated settings
// keep their formatting and their order.
func rewriteClaudeSettings(original []byte, command string, programNames []string, install bool) ([]byte, error) {
	top := newOrderedObject()
	if len(bytes.TrimSpace(original)) > 0 {
		var err error
		if top, err = parseOrderedObject(original); err != nil {
			return nil, fmt.Errorf("parse settings: %w", err)
		}
	}

	hooks := newOrderedObject()
	if raw, ok := top.get("hooks"); ok {
		var err error
		if hooks, err = parseOrderedObject(raw); err != nil {
			return nil, fmt.Errorf("parse settings: hooks: %w", err)
		}
	}

	var groups []json.RawMessage
	if raw, ok := hooks.get("PreToolUse"); ok {
		if err := json.Unmarshal(raw, &groups); err != nil {
			return nil, fmt.Errorf("parse settings: hooks.PreToolUse: %w", err)
		}
	}

	// Removing first makes install idempotent and shares one code path with
	// uninstall.
	kept, err := withoutPolicygateHooks(groups, programNames)
	if err != nil {
		return nil, err
	}
	if install {
		if kept, err = withPolicygateHook(kept, command); err != nil {
			return nil, err
		}
	}

	switch {
	case len(kept) > 0:
		encoded, err := json.Marshal(kept)
		if err != nil {
			return nil, err
		}
		hooks.set("PreToolUse", encoded)
	default:
		hooks.remove("PreToolUse")
	}
	if hooks.empty() {
		top.remove("hooks")
	} else {
		encoded, err := hooks.MarshalJSON()
		if err != nil {
			return nil, err
		}
		top.set("hooks", encoded)
	}

	encoded, err := top.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, encoded, "", "  "); err != nil {
		return nil, err
	}
	pretty.WriteByte('\n')
	return pretty.Bytes(), nil
}

// withoutPolicygateHooks drops every policygate entry, and any matcher group
// left with no hooks. Groups it does not touch are returned unchanged.
func withoutPolicygateHooks(groups []json.RawMessage, programNames []string) ([]json.RawMessage, error) {
	var kept []json.RawMessage
	for _, raw := range groups {
		group, ok := parseClaudeGroup(raw)
		if !ok {
			// A group shaped differently is not ours; leave it alone.
			kept = append(kept, raw)
			continue
		}
		remaining := make([]json.RawMessage, 0, len(group.hooks))
		for _, entry := range group.hooks {
			if !namesPolicygate(commandOfHookEntry(entry), programNames) {
				remaining = append(remaining, entry)
			}
		}
		if len(remaining) == len(group.hooks) {
			kept = append(kept, raw)
			continue
		}
		if len(remaining) == 0 {
			continue
		}
		group.hooks = remaining
		encoded, err := group.encode()
		if err != nil {
			return nil, err
		}
		kept = append(kept, encoded)
	}
	return kept, nil
}

// withPolicygateHook appends the hook to an existing Bash matcher group when
// there is one, so a user who already registered other Bash hooks keeps a
// single group.
// claudeMatchers are the tools policygate examines: the two that carry a shell
// command, and the three that are handed a path directly.
//
// Each is listed separately rather than as an alternation such as
// "Bash|PowerShell". A matcher that turns out to be compared literally rather
// than as a regular expression would then match neither tool and disable the
// hook outright, which is the one failure this must not risk. Plain names work
// under either reading.
//
// Read, Write and Edit reach the same files the shell does. Registering only
// the shell tools left `cat ~/.ssh/id_rsa` asking while a Read of that file
// passed, and a shell write to policygate's own configuration denied while a
// Write of it went through.
var claudeMatchers = []string{"Bash", "PowerShell", "Read", "Write", "Edit"}

func withPolicygateHook(groups []json.RawMessage, command string) ([]json.RawMessage, error) {
	entry := claudeHookEntry{Type: "command", Command: command}
	for _, matcher := range claudeMatchers {
		var err error
		if groups, err = withMatcherGroup(groups, matcher, entry); err != nil {
			return nil, err
		}
	}
	return groups, nil
}

// withMatcherGroup appends the hook to an existing group for matcher when there
// is one, so a user who already registered other hooks for that tool keeps a
// single group.
func withMatcherGroup(groups []json.RawMessage, matcher string, entry claudeHookEntry) ([]json.RawMessage, error) {
	encodedEntry, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	for i, raw := range groups {
		group, ok := parseClaudeGroup(raw)
		if !ok || group.matcher != matcher {
			continue
		}
		group.hooks = append(group.hooks, encodedEntry)
		encoded, err := group.encode()
		if err != nil {
			return nil, err
		}
		groups[i] = encoded
		return groups, nil
	}
	fresh := newOrderedObject()
	encodedMatcher, err := json.Marshal(matcher)
	if err != nil {
		return nil, err
	}
	fresh.set("matcher", encodedMatcher)
	group := &claudeGroup{object: fresh, matcher: matcher, hooks: []json.RawMessage{encodedEntry}}
	encoded, err := group.encode()
	if err != nil {
		return nil, err
	}
	return append(groups, encoded), nil
}

// --- Codex CLI: TOML ---

// rewriteCodexConfig replaces the registration in the marked block, or appends
// a block when the existing hook settings allow it. isSource reports whether
// a path in the keys of [hooks.state] names the file being updated.
//
// Codex keys what it records for a hook - whether the user trusted it, and
// whether it is enabled - by the hook's position among the
// [[hooks.PreToolUse]] elements of the file. An existing registration is
// therefore replaced where it stands, and uninstall renumbers the records of
// the hooks after it, which move up; otherwise each of them would take over
// the record of the hook before it. Content the block does not own is kept,
// in order, around the new block; see codexForeignContent.
func rewriteCodexConfig(original []byte, isSource func(string) bool, command string, programNames []string, install bool) ([]byte, error) {
	text := string(original)
	parts, err := splitCodexConfig(text, programNames)
	if err != nil {
		return nil, err
	}
	if !parts.owned && len(parts.content.lookalikes) != 0 {
		return nil, fmt.Errorf("cannot identify the managed policygate registration among %q; use the binary that registered it or review the block by hand", parts.content.lookalikes)
	}
	newline := codexLineEnding(text)
	if install {
		block := codexRegistrationBlock(command, newline)
		if parts.owned {
			return joinCodexPieces(newline, parts.before, parts.content.before, block, parts.content.after, parts.after), nil
		}
		if err := checkCodexAppend(text); err != nil {
			return nil, err
		}
		return joinCodexPieces(newline, parts.before, parts.content.before, parts.content.after, parts.after, block), nil
	}

	if !parts.owned {
		return original, nil
	}
	updated := joinCodexPieces(newline, parts.before, parts.content.before, parts.content.after, parts.after)
	renumbered, err := renumberAfterRemoval(string(updated), isSource, parts.before+parts.content.before)
	if err != nil {
		return nil, fmt.Errorf("cannot update Codex hook state (%w); review the hook and its state in /hooks", err)
	}
	return []byte(renumbered), nil
}

// renumberAfterRemoval renumbers the [hooks.state] records of the hooks that
// follow a removed [[hooks.PreToolUse]] element. preceding is the text of the
// original file before that element, which says its position.
func renumberAfterRemoval(updated string, isSource func(string) bool, preceding string) (string, error) {
	segments, err := splitCodexSegments(preceding)
	if err != nil {
		return "", err
	}
	group := 0
	for _, seg := range segments {
		if seg.array && slices.Equal(seg.key, codexHooksArray) {
			group++
		}
	}
	return renumberCodexHookState(updated, isSource, group)
}

// resolveCodexPath selects the path used for reading and atomic replacement.
// Windows normalizes ordinary paths before opening them. On Unix, resolving
// links first preserves the filesystem meaning of link/.. components.
func resolveCodexPath(path string) (string, error) {
	target := path
	if runtime.GOOS == "windows" && !strings.HasPrefix(path, "\\\\?\\") && !strings.HasPrefix(path, "\\??\\") {
		var err error
		target, err = filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("resolve %s: %w", path, err)
		}
	}
	resolved, err := resolveCodexPathAllowMissing(target, 0)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", path, err)
	}
	return resolved, nil
}

// EvalSymlinks requires the entire path to exist. Resolve missing components
// from the nearest existing ancestor, following a dangling link so the first
// install creates its destination.
func resolveCodexPathAllowMissing(path string, links int) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return filepath.Abs(resolved)
	}
	if !os.IsNotExist(err) {
		return "", err
	}

	info, statErr := os.Lstat(path)
	switch {
	case statErr == nil && info.Mode()&os.ModeSymlink != 0:
		if links >= 255 {
			return "", fmt.Errorf("too many symbolic links")
		}
		destination, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(destination) {
			dir, _ := filepath.Split(path)
			destination = dir + destination
		}
		return resolveCodexPathAllowMissing(destination, links+1)
	case statErr == nil:
		return "", err
	case !os.IsNotExist(statErr):
		return "", statErr
	}

	dir, name := filepath.Split(path)
	if name == "" {
		trimmed := strings.TrimRightFunc(path, func(r rune) bool { return r == '/' || runtime.GOOS == "windows" && r == '\\' })
		if trimmed == "" || trimmed == filepath.VolumeName(path) {
			return "", err
		}
		return resolveCodexPathAllowMissing(trimmed, links)
	}
	if name == "." || name == ".." {
		return "", err
	}
	if dir == "" {
		dir = "."
	}
	parent, err := resolveCodexPathAllowMissing(dir, links)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, name), nil
}

// State keys may use a symlink to the config. Match them against the file
// descriptor used to read the configuration, regardless of their spelling.
func readCodexConfig(target string) ([]byte, func(string) bool, error) {
	file, err := os.Open(target)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = file.Close() }()
	read, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	original, err := io.ReadAll(file)
	if err != nil {
		return nil, nil, err
	}
	isSource := func(path string) bool {
		if !filepath.IsAbs(path) {
			return false
		}
		info, err := os.Stat(path)
		return err == nil && os.SameFile(read, info)
	}
	return original, isSource, nil
}

// codexLookalikes returns the hook commands in the managed block that are
// shaped like a registration but were not recognized as one.
func codexLookalikes(original []byte, programNames []string) []string {
	parts, err := splitCodexConfig(string(original), programNames)
	if err != nil {
		return nil
	}
	return parts.content.lookalikes
}

// codexConfigParts is a config file split around the managed block.
type codexConfigParts struct {
	before, after string // outside the block
	content       codexBlockContent
	owned         bool // the block held a registration
}

func splitCodexConfig(body string, programNames []string) (codexConfigParts, error) {
	start, inner, offset := -1, 0, 0
	var value codexValue
	for rawLine := range strings.SplitAfterSeq(body, "\n") {
		lineStart := offset
		offset += len(rawLine)
		line := strings.TrimSpace(rawLine)
		if !value.open() {
			switch line {
			case codexBlockStart:
				if start >= 0 {
					return codexConfigParts{}, fmt.Errorf("found a second %q before its closing marker", codexBlockStart)
				}
				start, inner = lineStart, offset
			case codexBlockEnd:
				if start >= 0 {
					content, err := codexForeignContent(body[inner:lineStart], programNames)
					if err != nil {
						return codexConfigParts{}, fmt.Errorf("%w; fix the file by hand", err)
					}
					return codexConfigParts{
						before:  body[:start],
						after:   body[offset:],
						content: content,
						owned:   content.owned,
					}, nil
				}
			}
		}
		if err := value.scan(line); err != nil {
			return codexConfigParts{}, fmt.Errorf("cannot locate the managed block: %w", err)
		}
	}
	if start >= 0 {
		return codexConfigParts{}, fmt.Errorf("found %q without its closing %q; fix the file by hand", codexBlockStart, codexBlockEnd)
	}
	return codexConfigParts{before: body}, nil
}

// codexLineEnding returns the first line ending, defaulting to LF for a new
// file. If a file already mixes line endings, its existing lines are kept.
func codexLineEnding(text string) string {
	if n := strings.IndexByte(text, '\n'); n > 0 && text[n-1] == '\r' {
		return "\r\n"
	}
	return "\n"
}

// joinCodexPieces joins the non-empty pieces with one blank line between them.
func joinCodexPieces(newline string, pieces ...string) []byte {
	var kept []string
	for _, piece := range pieces {
		if piece = strings.Trim(piece, "\r\n"); strings.TrimSpace(piece) != "" {
			kept = append(kept, piece)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return []byte(strings.Join(kept, newline+newline) + newline)
}

func codexRegistrationBlock(command, newline string) string {
	return strings.Join([]string{
		codexBlockStart,
		"[[hooks.PreToolUse]]",
		"matcher = \"^(Bash|apply_patch)$\"",
		"",
		"[[hooks.PreToolUse.hooks]]",
		"type = \"command\"",
		"command = " + tomlString(command),
		codexBlockEnd,
	}, newline)
}

func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// --- ordered JSON object ---

// orderedObject keeps the key order of a JSON object. Rewriting one key in a
// file the user maintains by hand should not reshuffle the rest of it, which is
// what decoding into a map and re-encoding would do.
type orderedObject struct {
	keys   []string
	values map[string]json.RawMessage
}

func newOrderedObject() *orderedObject {
	return &orderedObject{values: map[string]json.RawMessage{}}
}

func parseOrderedObject(data []byte) (*orderedObject, error) {
	obj := newOrderedObject()
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("expected a JSON object")
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("expected an object key")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		obj.set(key, value)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return obj, nil
}

func (o *orderedObject) get(key string) (json.RawMessage, bool) {
	v, ok := o.values[key]
	return v, ok
}

func (o *orderedObject) set(key string, value json.RawMessage) {
	if _, exists := o.values[key]; !exists {
		o.keys = append(o.keys, key)
	}
	o.values[key] = value
}

func (o *orderedObject) remove(key string) {
	if _, exists := o.values[key]; !exists {
		return
	}
	delete(o.values, key)
	for i, k := range o.keys {
		if k == key {
			o.keys = append(o.keys[:i], o.keys[i+1:]...)
			break
		}
	}
}

func (o *orderedObject) empty() bool { return len(o.keys) == 0 }

func (o *orderedObject) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, key := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		b.Write(encodedKey)
		b.WriteByte(':')
		b.Write(o.values[key])
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// hookRegistration is what a host's configuration currently registers.
type hookRegistration struct {
	path     string
	exists   bool
	matchers []string
}

// missing reports the matchers a registration lacks. Only a file that already
// registers policygate is worth reporting on: one that registers nothing is a
// host this user has not set up, not a broken setup.
func (r hookRegistration) missing() []string {
	if len(r.matchers) == 0 {
		return nil
	}
	have := make(map[string]bool, len(r.matchers))
	for _, m := range r.matchers {
		have[m] = true
	}
	var absent []string
	for _, want := range claudeMatchers {
		if !have[want] {
			absent = append(absent, want)
		}
	}
	return absent
}

// inspectClaudeRegistration reports which matchers a settings file registers
// policygate under.
//
// A registration written before a matcher was added stays as it was: nothing
// rewrites it, and the gate reports no problem while a whole tool goes past it
// unexamined. That happened - a Claude Code registered before the PowerShell
// matcher existed listed ~/.ssh without a word, on a machine whose rules were
// already up to date. Rules and registration are upgraded separately, so both
// have to be checked.
func inspectClaudeRegistration(path string, programNames []string) hookRegistration {
	reg := hookRegistration{path: path}
	data, err := os.ReadFile(path)
	if err != nil {
		return reg
	}
	reg.exists = true

	var parsed struct {
		Hooks struct {
			PreToolUse []json.RawMessage `json:"PreToolUse"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return reg
	}
	for _, raw := range parsed.Hooks.PreToolUse {
		group, ok := parseClaudeGroup(raw)
		if !ok {
			continue
		}
		for _, entry := range group.hooks {
			if namesPolicygate(commandOfHookEntry(entry), programNames) {
				reg.matchers = append(reg.matchers, group.matcher)
				break
			}
		}
	}
	return reg
}

// reportOtherClaudeScope names a registration in the scope that was not just
// written to.
//
// Claude Code reads a project file and a user file, and install-hook writes one
// of them. Reporting only what it wrote leaves a registration in the other
// scope invisible - so an old one keeps running alongside the new one, and if
// it predates a matcher it examines less while looking no different. Finding
// that needed a doctor run nobody had a reason to make.
//
// An explicit --path means the caller chose the file outright; there is no
// other scope to speak of.
func otherClaudeScopeNotes(name, target, override string, programNames []string) []string {
	var notes []string
	if override != "" {
		return nil
	}
	// The flag that reaches the other file depends on which scope it is, so it
	// is derived here rather than written out - naming the wrong one would send
	// the reader to edit the file they are already looking at.
	for _, scope := range []struct{ user bool }{{false}, {true}} {
		path, err := hookConfigPath("claude", scope.user, "")
		if err != nil || path == target {
			continue
		}
		reg := inspectClaudeRegistration(path, programNames)
		if len(reg.matchers) == 0 {
			continue
		}
		flag := ""
		if scope.user {
			flag = " --user"
		}
		notes = append(notes, fmt.Sprintf("policygate %s: also registered in %s for %s", name, reg.path, strings.Join(reg.matchers, ", ")))
		if missing := reg.missing(); len(missing) > 0 {
			notes = append(notes, fmt.Sprintf("policygate %s: that one does not examine %s", name, strings.Join(missing, ", ")))
		}
		notes = append(notes, fmt.Sprintf("policygate %s: update it with `policygate install-hook --host claude%s`, or remove it with `policygate uninstall-hook --host claude%s`",
			name, flag, flag))
	}
	return notes
}

// reportOtherClaudeScope prints what otherClaudeScopeNotes found.
func reportOtherClaudeScope(name, target, override string, programNames []string) {
	for _, note := range otherClaudeScopeNotes(name, target, override, programNames) {
		fmt.Println(note)
	}
}

// claudeRegistrations reports the settings files a Claude Code hook can live in.
func claudeRegistrations(programNames []string) []hookRegistration {
	var out []hookRegistration
	for _, user := range []bool{false, true} {
		path, err := hookConfigPath("claude", user, "")
		if err != nil {
			continue
		}
		out = append(out, inspectClaudeRegistration(path, programNames))
	}
	return out
}

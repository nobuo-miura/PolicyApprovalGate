# PolicyApprovalGate

[English](README.md) | [日本語](README.ja.md)

[![CI](https://github.com/nobuo-miura/PolicyApprovalGate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nobuo-miura/PolicyApprovalGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/nobuo-miura/PolicyApprovalGate?include_prereleases)](https://github.com/nobuo-miura/PolicyApprovalGate/releases)
[![Go](https://img.shields.io/github/go-mod/go-version/nobuo-miura/PolicyApprovalGate)](go.mod)
[![License](https://img.shields.io/github/license/nobuo-miura/PolicyApprovalGate)](LICENSE)

PolicyApprovalGate is a PreToolUse hook that checks shell commands against local rules before Claude Code or Codex CLI runs them. On Claude Code, it also checks direct file access through Read, Write, and Edit.

It detects dangerous commands, pushes to protected branches, and access to out-of-project or sensitive paths, then records the decision in an audit log. It does not use AI or an LLM, so the same input always produces the same result.

> [!IMPORTANT]
> PolicyApprovalGate complements the host permission model, sandbox, and human review. It is neither a complete shell analyzer nor a security boundary, and should not be your only line of defense.

![Claude Code blocked from reading ~/.ssh](images/ss.gif)

In this example, PolicyApprovalGate blocks Claude Code from reading `~/.ssh` and returns the reason to the host.

## Features

- Deterministic local decisions without AI or an LLM
- Always-on protection against recursive force-deletion of the filesystem root or current user's home
- Configurable command rules and controls for pushes to protected branches
- Read, write, and delete policies for project boundaries, sensitive paths, and PolicyApprovalGate's own files
- Path tracking for `cd`, wrappers, and symlinks, with bounded PowerShell path extraction on Windows
- The same path policy applied to Claude Code's Read, Write, and Edit tools
- Target-path extraction and policy checks for Codex `apply_patch` calls
- Host-specific handling of Claude Code `ask` decisions and Codex deny conversion
- Auditing with rotation, hashing, and best-effort secret redaction, plus CLI-based configuration and hook management

## Supported environments

- Claude Code or Codex CLI with PreToolUse hooks
- macOS or Linux for normal runtime support
- Windows for experimental runtime support

Windows is built and unit-tested in CI, but remains experimental because PowerShell is not fully parsed. See [Windows and PowerShell](#windows-and-powershell) for details. Go 1.27 or later is required only when building from source.

On December 4, 2026, these hook paths were smoke-tested on macOS using the actual CLIs with local mock APIs.

| Host | Tested version | Tools exercised |
| --- | --- | --- |
| Codex CLI | 0.173.0 | `Bash`, native `apply_patch` |
| Claude Code | 2.1.332 | `Bash`, `Write` |

The Windows fixtures still use Codex CLI 0.147.0 and Claude Code 2.1.220 as their August 11, 2026 baseline.

## Quick start

### 1. Install

The installer places the binary in `~/.policygate/bin`. **No elevation is needed.** It also creates the initial configuration.

```bash
curl -fsSLO https://raw.githubusercontent.com/nobuo-miura/PolicyApprovalGate/main/install.sh
less install.sh   # read it before running it
sh install.sh
```

Windows uses `install.ps1` the same way.

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/nobuo-miura/PolicyApprovalGate/main/install.ps1 -OutFile install.ps1
Get-Content install.ps1   # read it before running it
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

| Flag | Purpose |
| --- | --- |
| `--version TAG` / `-Version TAG` | Install a specific release (default: the newest published) |
| `--dir PATH` / `-Dir PATH` | Install into this directory (default: `~/.policygate/bin`) |

To build the current checkout from source with Go 1.27 or later:

```bash
go build -o policygate ./cmd/policygate
```

Installation through Go is also available:

```bash
go install github.com/nobuo-miura/policyapprovalgate/cmd/policygate@latest
```

`go install` does not apply the release workflow's version stamp, so `policygate version` reports `dev`. Prefer the release installer when you need a versioned release binary.

The commands below assume that the installation directory is on `PATH`. Otherwise, use the absolute binary path printed by the installer, such as `~/.policygate/bin/policygate`.

### 2. Review or create the configuration

The installers run `policygate init` automatically. If you built from source or installed through Go, run it yourself:

```bash
policygate init
```

This creates `~/.policygate/config.yaml` by default and leaves an existing file unchanged. Set `POLICYGATE_CONFIG` before running it to create the file elsewhere. Review the generated policy before registering the hook.

### 3. Register the hook

```bash
policygate install-hook --host claude   # ./.claude/settings.local.json
policygate install-hook --host codex    # ~/.codex/config.toml (config.toml in CODEX_HOME if set)
```

`install-hook` registers the absolute path of the running binary. It is idempotent, preserves existing settings, and replaces the file atomically. When an existing file changes, PolicyApprovalGate writes a backup first.

Claude Code defaults to `.claude/settings.local.json` because the registration contains a machine-specific absolute path. It does not write that path to the shared, committable `.claude/settings.json`. To enable the hook for every project, use the user-level setting instead:

```bash
policygate install-hook --host claude --user
```

For Codex, the hook is registered in `config.toml` under `CODEX_HOME` when that environment variable is set, and in `~/.codex/config.toml` otherwise. As in Codex, a `CODEX_HOME` that is not an existing directory is an error.

After registering with Codex, run `/hooks`, review the displayed definition, and trust it. Codex skips hooks that are untrusted or have changed since they were trusted.

If you previously registered PolicyApprovalGate with Codex, rerun `policygate install-hook --host codex` with the same `--config` and `--path` arguments you used, if any. Review and trust the updated definition in `/hooks`. If you registered the hook by hand, update the matcher using the [configuration example](configs/codex-config.example.toml).

### 4. Verify the setup

```bash
policygate check-config
policygate doctor
policygate evaluate --host codex --command 'rm -rf /'
```

`evaluate` checks the string without executing the command.

## How decisions work

PolicyApprovalGate evaluates a command in this order:

1. Deny rules
2. Shell syntax parsing
3. Pushes to protected branches
4. Ask rules
5. Path scope, sensitive paths, and protected paths
6. Allow rules for audit classification
7. `unknown.action` or `parse_error.action`

An explicit deny always wins. Allow rules only classify audit records; they never bypass host approval. By default, operations that match no rule are delegated to the host's normal approval flow.

### File tools and apply_patch

Claude Code passes a file path, rather than command text, to its Read, Write, and Edit tools. PolicyApprovalGate applies only the path policies to these tools: `sensitive_paths`, `protected_paths`, `path_scope`, and self-protection. Command-oriented `deny`, `ask`, and `allow` rules and `unknown.action` do not apply. Matching filenames against command patterns would cause unintended matches and unnecessary prompts for ordinary file operations.

The native Codex `apply_patch` tool sends the patch body to the hook. PolicyApprovalGate extracts target paths from `*** Add File:`, `*** Update File:`, `*** Delete File:`, and `*** Move to:` markers and applies the same path policies as for Claude Code file tools. A move counts as a delete at the old path and a write at the new path. The audit log records the affected paths according to `audit.command_mode` and omits the patch body.

An `apply_patch` call delivered through `Bash` continues to use shell command rules and path policies. A heredoc is inspectable because its patch body appears in the command string. Target paths available only in a redirected file or dynamically generated input are outside what the hook can inspect.

For shell-delivered patches, paths containing `$` or a backtick are treated as unresolved. In a native `apply_patch` payload, these characters are literal parts of the filename.

Path-policy decisions are shared with shell analysis. For example, if the policy asks before `cat ~/.ssh/id_rsa` because it is a sensitive path, Claude Code's Read of the same file asks too.

### Host differences

| PolicyApprovalGate decision | Claude Code | Codex CLI |
| --- | --- | --- |
| `deny` | Reject | Reject |
| `ask` | Prompt the user | Convert to `deny` |
| No decision | Use the normal approval flow | Use the normal approval flow |

Codex PreToolUse hooks do not support a standalone `ask` decision, so `--host codex` converts it to `deny`. An omitted `--host` is also treated as non-Claude. Always pass `--host claude` when registering with Claude Code.

## Configuration

[internal/rules/default.yaml](internal/rules/default.yaml) contains every built-in setting and default value.

| Section | Purpose |
| --- | --- |
| `config_version` | Configuration schema version |
| `mode` | `enforce`, or `observe` to record without blocking |
| `deny` | Reject commands matched by Go RE2 regular expressions |
| `ask` | Prompt in Claude Code and reject in Codex |
| `allow` | Classify familiar low-risk commands for audit metadata |
| `protected_branches` | Control pushes to protected branches |
| `path_scope` | Control read / write / delete outside the project, and extra directories treated as inside it |
| `sensitive_paths` | Protect `.env`, SSH keys, credentials, and similar files |
| `protected_paths` | Reject writes and deletes to configuration and hook files |
| `unknown` | Action when no rule matches |
| `parse_error` | Action when shell syntax cannot be parsed |
| `audit` | Audit path, command recording, and rotation |

`unknown.action` and `parse_error.action` accept `defer`, `ask`, or `deny`:

```yaml
unknown:
  action: ask

parse_error:
  action: ask
```

This prompts under Claude Code but rejects under Codex. For example, `unknown.action: ask` under Codex also rejects ordinary build commands when they match no rule. `check-config` and `doctor` detect this combination and print a warning.

### Allowing specific directories outside the project

Paths matching `path_scope.extra_roots` are treated as inside the project. Use it for directories outside the project where writes should not prompt, such as the per-session scratchpad Claude Code creates.

```yaml
path_scope:
  extra_roots:
    - pattern: '^/private/tmp/claude-\d+/[^/]+/[^/]+/scratchpad(/|$)'
      reason: "Claude Code session scratchpad"
```

- Patterns are matched against the absolute path after `~`, `..`, and symbolic links are resolved. On macOS, `/tmp` resolves to `/private/tmp`. The separator is `/`, including on Windows
- A path that cannot be resolved (one containing `$VAR` and the like) never matches
- To avoid widening the scope too far, start a pattern with `^` and end it with `(/|$)`. An empty pattern is a configuration error
- Only the project scope widens. `sensitive_paths`, `protected_paths`, and self-protection still apply inside extra roots

### Separate configurations per host

Register separate files when Claude Code and Codex need different behavior:

```bash
policygate install-hook --host claude --config /absolute/path/.policygate/claude.yaml
policygate install-hook --host codex  --config /absolute/path/.policygate/codex.yaml
```

Pass an absolute path to `--config`. If an explicitly selected configuration cannot be loaded, enforce mode rejects the shell call. Validate each file before registering it:

```bash
policygate check-config --config /absolute/path/.policygate/codex.yaml
```

`POLICYGATE_CONFIG` remains available, but `--config` takes precedence. Use `--config` when assigning a different policy to each hook.

> [!WARNING]
> Do not use `/usr/bin/env POLICYGATE_CONFIG=... policygate` on Windows because `/usr/bin/env` is unavailable there.
>
> If the hook cannot start, the tool call may still continue. In a Codex CLI 0.147.0 test on Windows 11, the command ran without creating a PolicyApprovalGate audit record.
>
> Use `install-hook --config` to start PolicyApprovalGate directly with the intended configuration.

Keep policy files under `.policygate` when possible so the built-in `protected_paths` rules cover them. If a policy must live elsewhere, add that path to `protected_paths.patterns`.

### Upgrade an existing configuration

Policy files and hook registrations do not update themselves. Refresh both after upgrading PolicyApprovalGate:

```bash
policygate init --upgrade
policygate install-hook --host claude   # include --user if that is how it was registered
policygate doctor
```

`init --upgrade` writes a `config.yaml.bak.*` backup beside the existing file, then replaces it atomically.

User-defined `deny`, `ask`, `allow`, `sensitive_paths.patterns`, and `protected_paths.patterns` lists replace the built-in lists instead of extending them automatically. `--upgrade` restores missing built-in rules and reports each addition as a warning. Review those warnings because a rule removed on purpose may be restored.

## Path evaluation

For POSIX shells, PolicyApprovalGate parses syntax with `mvdan.cc/sh` and classifies supported arguments as read, write, or delete. It handles cases including:

- An earlier `cd`, such as `cd /tmp && rm -rf target`
- Existing symlinks inside the project that point outside it
- Symlinks created earlier in the same chain, such as `ln -s /outside escape && ...`
- Link placement for `ln -s SRC EXISTING_DIR` and `ln -s -t DIR SRC`
- Destinations used by `cp -t DIR SRC` and `install --target-directory=DIR SRC`
- Transparent wrappers such as `env`, `command`, and `nohup`
- Quoted paths containing spaces
- A `cd` inside a pipeline, subshell, conditional, background command, or loop

Paths that depend on unresolved variables, `cd -`, or similar runtime state are treated as indeterminate and evaluated conservatively. Unsupported commands produce no path accesses and continue to other rules or `unknown.action`.

### Case sensitivity

Rule matching for `deny`, `ask`, `allow`, `sensitive_paths`, and `protected_paths` ignores case on every platform. This prevents spellings such as `.ENV` or `RM` from bypassing rules on the default macOS and Windows filesystems.

On a genuinely case-sensitive filesystem, this can over-match a distinct file or program whose name differs only by case.

Project containment is handled differently: it is decided by probing the filesystem that holds the project root. If the root's last element with its letter case inverted refers to the same directory, paths are compared without regard to case; if that name does not exist, case is significant. Ignoring case where it matters would put a separate directory, such as `/Users/u/project` next to `/Users/u/Project`, inside the project. Probing also covers cases the OS alone cannot answer, such as a case-sensitive volume on macOS, or an ext4 casefold directory or network share on Linux.

When the root cannot be accessed, or its last element contains no letters (for example `/srv/2024`), the probe cannot decide, and the platform default applies: case-insensitive on macOS and Windows, case-sensitive elsewhere.

## Windows and PowerShell

The hosts expose PowerShell differently on Windows:

- Codex CLI sends PowerShell commands while reporting `tool_name: "Bash"`
- Claude Code has a `PowerShell` tool, so registration covers both `Bash` and `PowerShell`

PolicyApprovalGate determines the dialect from the host, tool name, and OS. The result appears in `doctor` and in the audit log's `dialect` field. Set `POLICYGATE_SHELL=posix|powershell` to override detection.

PowerShell support tokenizes cmdlets and parameters to recover paths; it is not a complete parser.

| Capability | POSIX | PowerShell |
| --- | --- | --- |
| `deny` / `ask` / `allow` | Supported | Supported |
| `path_scope` / `sensitive_paths` / `protected_paths` | Supported | Supported for recovered paths |
| `cd` tracking | Supported | Not supported; later relative paths become indeterminate |
| Symlink resolution | Supported | Not supported |

The PowerShell classifier handles `-Path`, `-LiteralPath`, `-Destination`, positional arguments, common aliases, and comma-separated arrays. It cannot reliably determine:

- A target arriving through a pipeline
- A path built from variables, subexpressions, or string concatenation
- A relative path after `Set-Location`
- The paths produced by wildcard expansion
- Backtick-obfuscated input

Operations it cannot recover follow `unknown.unanalyzed_action` or `parse_error.unanalyzed_action`, both of which default to `ask`.

Because Codex on Windows converts `ask` to `deny`, the defaults may reject ordinary work. If needed, give Codex its own policy and change the fallback:

```yaml
unknown:
  unanalyzed_action: defer
parse_error:
  unanalyzed_action: defer
```

Text rules and path policies for paths that the PowerShell tokenizer can recover still apply with this setting.

### Windows path spellings

Path policies match against `/`-separated paths. Paths recovered from PowerShell commands are normalized before matching, whatever OS PolicyApprovalGate runs on:

- `\` is replaced with `/`
- A path starting with `$env:USERPROFILE`, `$HOME`, `%USERPROFILE%`, or `%HOMEPATH%` is treated as a path under the home directory (`~`)
- Extended-length prefixes such as `\\?\C:\...` and `\\?\UNC\server\share\...` are removed
- A drive-relative path such as `C:.env` is treated as indeterminate, because the per-drive working directory is unknown. The name after `C:` is still matched against `sensitive_paths` and the other path rules

When checking whether a path is inside the project, PolicyApprovalGate resolves it using the host OS's path rules. For example, the normalized path `C:/temp/note.txt` is absolute on Windows but relative to the working directory on macOS and Linux. UNC paths such as `\\server\share\...` start with `//` after normalization and are treated as absolute on all platforms.

Before opening a file, Win32 drops trailing dots and spaces from a name and treats `name:stream` as an alternate data stream (ADS) of the same file. `.env.`, `.env `, and `.env:hidden` are therefore all matched as `.env`. This always applies to paths recovered from PowerShell. For POSIX shell commands and the paths in Claude Code's Read, Write, and Edit tools, it applies only when PolicyApprovalGate runs on Windows.

### Built-in deny rules for PowerShell

The built-in `deny` list includes rules for PowerShell and cmd.exe. Because Codex on Windows sends PowerShell commands as `Bash`, these rules apply to every command regardless of dialect or OS. For example, these rules also deny `rmdir ~` in a POSIX shell.

The rules focus on operations that are hard to undo or affect system security. Examples include the following commands.

| Target | Examples |
| --- | --- |
| Deleting a drive root or the user profile | `Remove-Item C:\`, `rm $env:USERPROFILE`, `Remove-Item ~`, `rd /s C:\` |
| Formatting or repartitioning a disk | `Format-Volume`, `Clear-Disk`, `Initialize-Disk`, `diskpart` |
| Power state changes | `Stop-Computer`, `Restart-Computer` |
| Running downloaded content directly | `iwr ... \| iex`, `irm ... \| Invoke-Expression` |
| Deleting shadow copies or backup catalogs | `vssadmin delete ...`, `wbadmin delete ...` |
| Changing the boot configuration | `bcdedit` |
| Disabling the execution policy | `Set-ExecutionPolicy Bypass`, `Set-ExecutionPolicy Unrestricted` |
| Reconfiguring Microsoft Defender | `Set-MpPreference`, `Add-MpPreference`, `Remove-MpPreference` |
| Forced registry deletion or deleting a hive root | `reg delete HKLM\... /f`, `Remove-Item HKCU:\` |
| Taking ownership of an entire drive or granting full control recursively | `takeown /f C:\ /r`, `icacls .\build /grant Everyone:F /T` |
| Encoded commands | `powershell -EncodedCommand ...` (including `-e`, `-ec`, and `-enc`) |
| Accessing PolicyApprovalGate or hook configuration through an interpreter | A `powershell`, `pwsh`, or `cmd` command line that contains `.policygate`, `.claude\settings.json`, or a similar path |

- The delete rules deny a drive root or the user profile as the target, with or without `-Recurse`. PowerShell accepts abbreviated parameter names (`-Recurse` also works as `-r`), so the rules do not depend on the switch.
- Defender changes are denied whichever setting they touch. `Set-MpPreference` has many parameters that can be abbreviated, so listing only the dangerous ones is not possible.
- Encoded commands cannot be analyzed, so they are always denied.
- Sensitive files such as `.env` and SSH keys are protected by `sensitive_paths` on the recovered paths, not by deny rules.
- These rules match how a command is written. A command assembled from variables or string concatenation may not be detected.

## Audit log

Decisions are written as JSON Lines to `~/.policygate/log/audit.log` by default.

- Each record includes the host the decision was made under (`--host` / `POLICYGATE_HOST`) in the `host` field (e.g. `claude`, `codex`; empty when none was declared)
- New directories use mode `0700`; new log files use `0600`
- Permissions of existing directories are left unchanged
- Existing symlinks, FIFOs, devices, and other non-regular files are rejected
- The final log file is opened without following symlinks
- A cross-process lock serializes concurrent writes and rotation
- `max_bytes` and `max_files` control rotation
- `command_mode` supports `redacted`, `full`, `hash`, and `none`

`redacted` recognizes common token assignments, Authorization headers, URL userinfo, curl Basic-auth flags, and MySQL / MariaDB password flags. Redaction is not exhaustive and can also hide ordinary text. Use `hash` or `none` when command contents are unnecessary.

## CLI reference

| Command | Purpose |
| --- | --- |
| `policygate install-hook --host (claude or codex)` | Register a PreToolUse hook |
| `policygate uninstall-hook --host (claude or codex)` | Remove only the PolicyApprovalGate registration |
| `policygate check-config` | Validate the configuration schema and values |
| `policygate doctor` | Diagnose version, OS, configuration, registration, dialect, and self-protection |
| `policygate evaluate --command CMD` | Evaluate a command without executing it |
| `policygate evaluate --tool apply_patch --command PATCH` | Evaluate patch paths without applying the patch |
| `policygate evaluate --tool Read\|Write\|Edit --file-path PATH` | Evaluate path policy without accessing the file |
| `policygate observe` | Record decisions without blocking |
| `policygate version` | Print the version |
| `policygate help` | Print help |

Hook registration supports these flags:

| Flag | Applies to | Purpose |
| --- | --- | --- |
| `--user` | Install and uninstall | Target Claude Code's user settings |
| `--path PATH` | Install and uninstall | Select the registration file |
| `--config PATH` | Install | Add an absolute policy path to the registered command |
| `--dry-run` | Install and uninstall | Print the result without changing the file |

Complete manual examples are available for [Claude Code](configs/claude-code.settings.example.json) and [Codex](configs/codex-config.example.toml). Write Windows paths with forward slashes, as in `D:/bin/policygate.exe`.

Running without arguments enters hook mode and reads one PreToolUse JSON payload from standard input. When standard input is a terminal it does not wait: it prints what to run instead and exits with code 2, as unknown subcommands and flags do.

## Non-Goals

PolicyApprovalGate intentionally does not aim to do the following:

- **Replace a sandbox or permission model.** PolicyApprovalGate complements these safeguards; it is not a standalone last line of defense.
- **Use AI or an LLM to make decisions.** All decisions are based on deterministic rules, ensuring that the same input produces the same result and that the reasoning can be audited later.
- **Fully emulate a shell.** Because commands are evaluated without being executed, values that are known only at runtime cannot be handled by design.
- **Detect every obfuscated command.** PolicyApprovalGate is designed to reduce mistakes and overlooked risks, not to prevent every deliberate bypass attempt.
- **Monitor network traffic.** It inspects commands only when they are issued.
- **Inspect every tool call.** PolicyApprovalGate inspects shell commands on both hosts, `apply_patch` among them, and Claude Code's Read, Write, and Edit tools. Other calls are out of scope, and coverage grows only after behavior has been measured against a real host.

## Limitations

Unlike the non-goals above, these are constraints of the current implementation.

- Bounded parsing cannot resolve commands or paths produced at runtime through variables, command substitution, or unsupported syntax.
- PowerShell pipelines, wildcard expansion, and relative paths after `Set-Location` cannot be tracked completely. See [Windows and PowerShell](#windows-and-powershell).
- If an `apply_patch` target appears only in a separate file or dynamically generated input, and not in the command string received by the hook, its path cannot be inspected.
- Git aliases are not resolved. Use remote branch protection when the rule must be enforced.
- Pipelines, subshells, and conditionals are not modeled with complete execution semantics.
- A normal directory created earlier in the same chain does not exist during analysis, so a later `cd` may be treated as failed.
- An invalid explicit policy returns deny, but hook-input, decision-output, or audit-log failures cannot always replace the host decision.
- The bundled rules are a starting point and should be adapted to your environment.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, required checks, rule proposals, fuzz seeds, and pull request guidance.

Lint configuration is in [.golangci.yml](.golangci.yml), and CI is defined in [.github/workflows/ci.yml](.github/workflows/ci.yml). GitHub Actions are pinned to commit SHAs rather than tags.

Pushing a `v*` tag runs the [release workflow](.github/workflows/release.yml), which builds amd64 and arm64 binaries for darwin, linux, and windows, generates `SHA256SUMS`, and creates a draft GitHub release. A maintainer reviews the draft and publishes it manually; see [CONTRIBUTING.md](CONTRIBUTING.md#releases) for the release criteria and steps.

See [SECURITY.md](SECURITY.md) for private vulnerability-reporting instructions.

## License

[MIT License](LICENSE)

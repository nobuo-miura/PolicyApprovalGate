# Contributing to PolicyApprovalGate

[English](CONTRIBUTING.md) | [日本語](CONTRIBUTING.ja.md)

Thank you for contributing. Issues, pull requests, and commit messages are written in English so they remain accessible to the whole project community.

Security-sensitive bypasses must not be reported in a public issue. See [Reporting security issues](#reporting-security-issues) before sharing a reproduction.

## Development setup

PolicyApprovalGate requires Go 1.27 or later, as declared in [`go.mod`](go.mod); CI uses the newest 1.27 patch release. Clone the repository, then verify the checkout:

```bash
go mod download
go build ./...
go test ./...
```

The project uses `golangci-lint`; install a version compatible with [the CI configuration](.github/workflows/ci.yml), or run the same version through your preferred isolated tool setup.

## Before opening a pull request

Run the full local checks:

```bash
gofmt -w .
go mod tidy -diff
go vet ./...
go test -race ./...
golangci-lint run ./...
go tool govulncheck ./...
go build ./...
```

`gofmt -w .` changes files; review its diff before committing. Add or update focused tests for behavior changes. Keep `README.md` and `README.ja.md` semantically synchronized when user-facing behavior or documentation changes.

### Windows notes

- The repository enforces LF line endings through `.gitattributes`. An older checkout may need `git add --renormalize .` before formatting checks pass.
- `go test -race` requires CGO and a supported C compiler. If the local Windows environment has no compiler, run `go test ./...` and rely on the Linux CI race job.
- Windows Defender Application Control may block temporary executables used by tests in `internal/gitpush`.
- Tests that create symbolic links may require Developer Mode or an elevated shell on Windows.
- Keep PowerShell 5.1-compatible scripts ASCII-only because BOM-less UTF-8 may otherwise be decoded using a legacy code page.
- Do not hard-code platform-specific quoting in assertions. Test the intended property, or expose OS-dependent decisions so both branches can be tested.

## Commits and pull requests

Use [Conventional Commits](https://www.conventionalcommits.org/) for commit subjects, for example `fix: reject an escaped destructive command` or `docs: clarify Windows test requirements`.

Keep each pull request focused on one problem. Before submitting it:

1. Link the relevant issue, or explain why no issue is needed.
2. Describe the behavior before and after the change.
3. Add regression tests for fixes and unit tests for new behavior.
4. Run the checks above and report any check that could not be run locally.
5. Update both READMEs and examples when the public behavior changes.

Maintainers first review the scope and security impact, then the implementation, tests, cross-platform behavior, and documentation. Address review comments with additional commits; maintainers may squash when merging.

## Proposing a rule

Use the rule-proposal issue form before opening a pull request. A deny or ask rule proposal must include:

- the exact command or command family it targets and why it is dangerous;
- the proposed regular expression or matching approach;
- the applicable dialect: POSIX shell, PowerShell, or both;
- positive tests that must match; and
- realistic safe commands that could be false positives and must not match.

A proposal without false-positive examples is incomplete. Prefer the narrowest rule that captures the security property. Do not broaden a rule merely to catch visually similar commands.

## Reporting security issues

If a bypass could have real security impact, follow [SECURITY.md](SECURITY.md) and report it privately through a GitHub Security Advisory. Do not publish the bypass command, sensitive paths, credentials, or exploit details in an issue. If you are unsure whether a report is sensitive, use the private route.

The public bypass form is only for non-sensitive classification gaps that are safe to disclose.

## Adding fuzz seeds

The fuzz targets are `FuzzParseDoesNotPanic`, `FuzzClassifyDoesNotPanic`, and `FuzzCheckDoesNotPanic`. For a small, readable regression input, add an `f.Add(...)` seed to the closest target and add a named unit test when a specific decision must be preserved.

For a corpus file produced by `go test -fuzz`, place the minimized file under the matching package's `testdata/fuzz/<FuzzTarget>/` directory. Keep only minimal, non-sensitive inputs, and verify it with:

```bash
go test ./internal/shellparse -run=FuzzParseDoesNotPanic
go test ./internal/pathpolicy -run=FuzzClassifyDoesNotPanic
go test ./internal/gitpush -run=FuzzCheckDoesNotPanic
```

Never add credentials, private paths, or unreviewed production commands to the corpus.

## Releases

This section is for maintainers. Contributors do not need to perform any of these steps.

Dependabot opens dependency update pull requests weekly. Do not release for each one; tag a release according to these rules:

- Release bypass fixes and security fixes without waiting for other changes.
- Release features, bug fixes, and Go module updates together once they have accumulated.
- Do not release for CI or documentation changes that do not affect the distributed binaries. Changes to the release workflow's build conditions (Go setup, build flags, target OS and architecture) do affect them and warrant a release.

Before 1.0.0, bump the version as follows:

- Patch: dependency updates, build changes that keep behavior and compatibility, and bug fixes that restore documented behavior, including fixes that change decisions, such as bypass or false-positive fixes.
- Minor: new features, intentional decision changes such as changes to built-in rules or defaults, and changes that affect configuration compatibility.

Pushing a `v*` tag runs the [release workflow](.github/workflows/release.yml), which runs the checks on Linux, cross-builds the archives for every OS and architecture, and creates a draft GitHub release. The release workflow does not run tests on macOS or Windows.

Before tagging, confirm the following. A tag can be installed with `go install …@latest` as soon as it is pushed, and a version cached by the Go module proxy cannot be withdrawn; fix a problem with a new tag.

1. [CI](.github/workflows/ci.yml) for the target commit has passed on Ubuntu, macOS, and Windows.
2. If the release changes hook registration, input, or decisions (including the `mvdan.cc/sh` shell parser, the YAML library, or the Go version), run the [host smoke tests](#host-smoke-tests) and update the date and tested versions in both READMEs.
3. Pull requests merged since the previous release are labeled. Generated release notes are [categorized](.github/release.yml) by the labels present when the draft is created.

After the draft is created, publish it in this order:

1. Fetch the draft's assets with `gh release download vX.Y.Z` (draft assets are not available from public URLs). Confirm that all six archives match `SHA256SUMS`, that each contains only the binary, and that `policygate version` from a binary you can run prints the tag.
2. Review the release notes and publish the draft manually, not as a pre-release. The default installers fetch from `/releases/latest`, so nothing reaches users through them until the draft is published.
3. After publishing, run `scripts/verify-install.sh vX.Y.Z <previous tag>` on macOS or Linux and `powershell -ExecutionPolicy Bypass -File scripts\verify-install.ps1 -Tag vX.Y.Z -PinnedTag <previous tag>` on Windows. Each runs this checkout's installer twice in a temporary home directory and checks that it installs the new tag without a version and the previous tag when that one is requested, along with the checksum verification and the created configuration. The requested tag differs from the new one so that an installer ignoring the version request is caught. The scripts leave your everyday binary and configuration untouched.

### Host smoke tests

Build the release candidate and create a disposable Git repository for each host. Pass the absolute path to a test policy with `install-hook --config`. Use the default project-local registration for Claude Code and point `install-hook --path` at `.codex/config.toml` inside the test repository for Codex. In Codex, trust the test repository, then review and trust the displayed definition in `/hooks`.

- Add one disposable file to `protected_paths.patterns` to deny writes. Add another to `sensitive_paths.patterns` and set `sensitive_paths.policy.write` to `ask`. Keep the audit log in a disposable location too.
- In Codex, confirm that a harmless `Bash` operation and an `apply_patch` edit to an ordinary file use the normal approval flow. Try editing the deny and ask targets with `apply_patch` and confirm that both edits are blocked and leave the files unchanged.
- In Claude Code, confirm that a harmless `Bash` operation uses the normal approval flow, a write through a file tool to the deny target is blocked, and a write to the ask target requests confirmation.
- Check the host name, tool name, and decision in the audit log. If the host changes the payload shape, add a fixture with credentials and personal paths removed.

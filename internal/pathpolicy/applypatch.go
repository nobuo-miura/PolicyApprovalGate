package pathpolicy

import (
	"path/filepath"
	"strings"
	"unicode"
)

// A patch carries the paths it changes in these markers.
const (
	patchAddFile    = "*** Add File"
	patchUpdateFile = "*** Update File"
	patchDeleteFile = "*** Delete File"
	patchMoveTo     = "*** Move to"
)

// applyPatchNames mirrors the shell command spellings recognized by Codex.
var applyPatchNames = map[string]bool{"apply_patch": true, "applypatch": true}

// isApplyPatch reports whether a command name invokes apply_patch.
func isApplyPatch(name string) bool {
	return applyPatchNames[strings.ToLower(name)]
}

// ClassifyPatch reports the paths in a native Codex apply_patch payload.
func ClassifyPatch(text string) []Access {
	return classifyApplyPatch(text, false)
}

// classifyApplyPatch also accepts shell text for a patch delivered as an
// argument or heredoc. A heredoc body is not present in the command's argv.
//
// Codex trims headers outside update hunks. Within an update, a line starting
// with a space is file context, even if it looks like another header.
func classifyApplyPatch(text string, shellWrapped bool) []Access {
	var out []Access
	updating := false
	// Index of the most recent Update File, which a Move to would rename.
	pendingUpdate := -1
	for _, line := range strings.Split(text, "\n") {
		if updating {
			line = strings.TrimRightFunc(line, unicode.IsSpace)
		} else {
			line = strings.TrimSpace(line)
		}
		header, path, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if !shellWrapped {
			path, ok = strings.CutPrefix(path, " ")
			if !ok {
				continue
			}
		}
		switch header {
		case patchUpdateFile:
			out = append(out, patchAccess(path, OpWrite, shellWrapped))
			pendingUpdate = len(out) - 1
			updating = true
		case patchAddFile:
			out = append(out, patchAccess(path, OpWrite, shellWrapped))
			pendingUpdate = -1
			updating = false
		case patchDeleteFile:
			out = append(out, patchAccess(path, OpDelete, shellWrapped))
			pendingUpdate = -1
			updating = false
		case patchMoveTo:
			out = append(out, patchAccess(path, OpWrite, shellWrapped))
			// A rename leaves nothing at the old path, so the file named by the
			// Update File above this is being removed, not written. Delete is
			// also the stricter reading of the two, which is the right way to
			// be wrong about a file that is going away.
			if pendingUpdate >= 0 {
				out[pendingUpdate].Op = OpDelete
				pendingUpdate = -1
			}
		}
	}
	return out
}

// patchAccess builds the access for one marker's path.
func patchAccess(rest string, op Op, shellWrapped bool) Access {
	if !shellWrapped {
		path := filepath.ToSlash(rest)
		// The path resolver expands a leading tilde for shell input. In a
		// native patch it names a literal file or directory under the cwd.
		if path == "~" || strings.HasPrefix(path, "~/") {
			path = "./" + path
		}
		return Access{Path: path, Op: op}
	}
	path := strings.TrimSpace(rest)
	path = strings.Trim(path, `"'`)
	access := Access{Path: path, Op: op}
	// An unquoted heredoc and a double-quoted argument expand before
	// apply_patch sees them, so a path carrying an expansion is not the path
	// that will be written. A quoted heredoc does not expand, and its $ is
	// simply part of the name. The command text retains that distinction, but
	// this classifier deliberately does not model the quoting context around
	// every patch-delivery form. Reporting both as unresolved errs toward
	// examining a literal $ too closely rather than checking the wrong path.
	if path == "" || strings.ContainsAny(path, "$`") {
		access.Indeterminate = true
	}
	return access
}

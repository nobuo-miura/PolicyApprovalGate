package main

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The managed block in ~/.codex/config.toml is not always only what
// install-hook wrote. Codex inserts the tables it writes, such as the trust
// records in [hooks.state], before the trailing comment of the file; when the
// block is last in the file, that comment is codexBlockEnd, so those tables
// land inside the block. A user may also append a hook of their own there.
//
// Telling them apart takes the structure TOML gives the block, not the text of
// its headers: `[[hooks."PreToolUse"]]` names the same array as
// `[[hooks.PreToolUse]]`, and a [[hooks.PreToolUse.hooks]] table belongs to the
// most recent [[hooks.PreToolUse]] element even when another table sits
// between them. This file reads just enough TOML to do that - table headers,
// keys and hook command values. It skips unrelated values, including ones
// that span multiple lines, while looking for table headers.

var (
	codexHooksArray = []string{"hooks", "PreToolUse"}
	codexHookEntry  = []string{"hooks", "PreToolUse", "hooks"}
)

// codexSegment is one table of the block: its header line and the lines up to
// the next header. The segment before the first header has no header.
type codexSegment struct {
	key         []string
	array       bool
	lines       []string
	assignments []string // first line of each assignment
}

// codexBlockContent is a managed block's body read for its registration.
type codexBlockContent struct {
	// before and after are the content the block does not own, in original
	// order, on either side of the registration.
	before, after string
	// owned reports whether the block held a registration.
	owned bool
	// lookalikes are hook commands that are shaped like a registration -
	// a program given --host - but do not run a program of this name.
	lookalikes []string
}

// codexForeignContent reads a managed block's body. The registration is the
// first [[hooks.PreToolUse]] element whose hooks run policygate, together with
// the tables that belong to it; install-hook writes exactly one.
//
// A later policygate element is somebody's own, for example a second policy
// registered by hand, and is kept. So is an element whose program has another
// name, even at the top of the block. A binary registered under another name
// is reported as a lookalike so its registration can be handled separately.
func codexForeignContent(inner string, programNames []string) (codexBlockContent, error) {
	segments, err := splitCodexSegments(inner)
	if err != nil {
		return codexBlockContent{}, fmt.Errorf("in the policygate block: %w", err)
	}

	// Group each [[hooks.PreToolUse]] element with the tables under it. A
	// table under hooks.PreToolUse always belongs to the latest element, so
	// an unrelated table in between does not end the element.
	owner := make([]int, len(segments)) // index of the element, or -1
	var elements []int
	current := -1
	for i, seg := range segments {
		owner[i] = -1
		switch {
		case seg.array && slices.Equal(seg.key, codexHooksArray):
			current = i
			owner[i] = i
			elements = append(elements, i)
		case current >= 0 && len(seg.key) > len(codexHooksArray) && slices.Equal(seg.key[:len(codexHooksArray)], codexHooksArray):
			owner[i] = current
		}
	}

	// The commands of each element's hooks, written either as
	// [[hooks.PreToolUse.hooks]] tables or as an inline array.
	commands := map[int][]string{}
	for i, seg := range segments {
		switch {
		case owner[i] == i:
			inline, err := codexInlineHookCommands(seg)
			if err != nil {
				return codexBlockContent{}, err
			}
			commands[i] = append(commands[i], inline...)
		case owner[i] >= 0 && seg.array && slices.Equal(seg.key, codexHookEntry):
			command, err := codexCommand(seg)
			if err != nil {
				return codexBlockContent{}, err
			}
			commands[owner[i]] = append(commands[owner[i]], command)
		}
	}

	registration := -1
	var content codexBlockContent
	for _, element := range elements {
		for _, command := range commands[element] {
			switch {
			case namesPolicygate(command, programNames):
				if registration < 0 {
					registration = element
				}
			case element != registration:
				if _, hasHost := hookProgram(command); hasHost {
					content.lookalikes = append(content.lookalikes, command)
				}
			}
		}
	}

	var kept [2][]string // before and after the registration
	side := 0
	for i, seg := range segments {
		if registration >= 0 && owner[i] == registration {
			// The registration is rewritten whole, so anything else under it
			// would be lost.
			for _, command := range commands[registration] {
				if !namesPolicygate(command, programNames) {
					return codexBlockContent{}, fmt.Errorf("the policygate hook also runs %q; move that hook out of the block by hand", command)
				}
			}
			if i != registration && (!seg.array || !slices.Equal(seg.key, codexHookEntry)) {
				return codexBlockContent{}, fmt.Errorf("the policygate hook has a table [%s] that install-hook did not write; move it out of the block by hand", strings.Join(seg.key, "."))
			}
			side = 1
			continue
		}
		kept[side] = append(kept[side], seg.lines...)
	}
	content.before, content.after = strings.Join(kept[0], ""), strings.Join(kept[1], "")
	content.owned = registration >= 0
	return content, nil
}

// codexInlineHookCommands returns the commands of an element's hooks written
// as an inline array: hooks = [{ type = "command", command = "..." }].
func codexInlineHookCommands(seg codexSegment) ([]string, error) {
	var commands []string
	for _, trimmed := range seg.assignments {
		key, rest, err := parseTOMLKey(trimmed)
		if err != nil {
			return nil, fmt.Errorf("cannot read %q in the policygate block: %w", trimmed, err)
		}
		if len(key) == 0 || key[0] != "hooks" {
			continue
		}
		if len(key) != 1 {
			return nil, fmt.Errorf("cannot read %q in the policygate block: hooks must be an array of tables", trimmed)
		}
		value, ok := strings.CutPrefix(strings.TrimLeft(rest, " \t"), "=")
		if !ok {
			return nil, fmt.Errorf("cannot read %q in the policygate block: expected =", trimmed)
		}
		tables, err := parseInlineTableArray(value)
		if err != nil {
			return nil, fmt.Errorf("cannot read %q in the policygate block: %w", trimmed, err)
		}
		for _, table := range tables {
			commands = append(commands, table["command"])
		}
	}
	return commands, nil
}

// parseInlineTableArray parses a single-line array of inline tables whose
// values are strings or other scalars, and returns each table's string values.
// Nested arrays and tables are refused.
func parseInlineTableArray(s string) ([]map[string]string, error) {
	s = strings.TrimLeft(s, " \t")
	if !strings.HasPrefix(s, "[") {
		return nil, errors.New("expected an array of inline tables")
	}
	s = s[1:]
	var tables []map[string]string
	for {
		s = strings.TrimLeft(s, " \t")
		if strings.HasPrefix(s, "]") {
			return tables, checkLineEnd(s[1:])
		}
		if !strings.HasPrefix(s, "{") {
			return nil, errors.New("expected an inline table")
		}
		table := map[string]string{}
		s = s[1:]
		for {
			s = strings.TrimLeft(s, " \t")
			if strings.HasPrefix(s, "}") {
				s = s[1:]
				break
			}
			key, rest, err := parseTOMLKey(s)
			if err != nil {
				return nil, err
			}
			rest, ok := strings.CutPrefix(strings.TrimLeft(rest, " \t"), "=")
			if !ok {
				return nil, errors.New("expected =")
			}
			rest = strings.TrimLeft(rest, " \t")
			switch {
			case strings.HasPrefix(rest, `"`), strings.HasPrefix(rest, "'"):
				value, after, err := parseTOMLString(rest)
				if err != nil {
					return nil, err
				}
				table[strings.Join(key, ".")] = value
				rest = after
			case strings.HasPrefix(rest, "["), strings.HasPrefix(rest, "{"):
				return nil, errors.New("nested arrays and tables are not supported here")
			default:
				n := strings.IndexAny(rest, ",}")
				if n <= 0 {
					return nil, errors.New("expected a value")
				}
				rest = rest[n:]
			}
			rest = strings.TrimLeft(rest, " \t")
			if after, ok := strings.CutPrefix(rest, ","); ok {
				rest = after
			} else if !strings.HasPrefix(rest, "}") {
				return nil, errors.New("expected , or }")
			}
			s = rest
		}
		tables = append(tables, table)
		s = strings.TrimLeft(s, " \t")
		if after, ok := strings.CutPrefix(s, ","); ok {
			s = after
		} else if !strings.HasPrefix(s, "]") {
			return nil, errors.New("expected , or ]")
		}
	}
}

// splitCodexSegments splits TOML at its table headers. A line that starts
// inside a value belongs to the current segment even if it looks like a header.
func splitCodexSegments(inner string) ([]codexSegment, error) {
	segments := []codexSegment{{}}
	var value codexValue
	for _, line := range strings.SplitAfter(inner, "\n") {
		if line == "" {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if value.open() {
			if err := value.scan(trimmed); err != nil {
				return nil, err
			}
		} else if strings.HasPrefix(trimmed, "[") {
			key, array, err := parseTOMLHeader(trimmed)
			if err != nil {
				return nil, fmt.Errorf("cannot read %q: %w", trimmed, err)
			}
			segments = append(segments, codexSegment{key: key, array: array})
		} else if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			if err := value.scan(trimmed); err != nil {
				return nil, fmt.Errorf("cannot read %q: %w", trimmed, err)
			}
			last := &segments[len(segments)-1]
			last.assignments = append(last.assignments, trimmed)
		}
		last := &segments[len(segments)-1]
		last.lines = append(last.lines, line)
	}
	if value.open() {
		return nil, errors.New("unterminated value")
	}
	return segments, nil
}

// codexHookState is the table Codex records each hook's trust and enabled
// state in, one sub-table per hook keyed "<source>:<event>:<group>:<handler>".
var codexHookState = []string{"hooks", "state"}

// renumberCodexHookState drops the pre_tool_use records of group in the file
// isSource accepts, and moves the records of later groups up by one, to
// follow the hooks they describe when the element at group is removed.
//
// It reads the whole file, and fails rather than leave a record behind when a
// record or a hook could be written in a form it does not follow: as a
// key/value pair rather than a table, or in a value it cannot read.
func renumberCodexHookState(text string, isSource func(string) bool, group int) (string, error) {
	segments, err := splitCodexSegments(text)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, seg := range segments {
		if err := checkCodexHookForms(seg); err != nil {
			return "", err
		}
		lines := seg.lines
		if !seg.array && len(seg.key) == 3 && slices.Equal(seg.key[:2], codexHookState) {
			if src, g, handler, ok := parseCodexHookStateKey(seg.key[2]); ok && isSource != nil && isSource(src) {
				switch {
				case g == group:
					continue
				case g > group:
					key := fmt.Sprintf("%s:pre_tool_use:%d:%s", src, g-1, handler)
					header := "[hooks.state." + tomlString(key) + "]" + codexLineEnding(lines[0])
					lines = append([]string{header}, lines[1:]...)
				}
			}
		}
		for _, line := range lines {
			b.WriteString(line)
		}
	}
	return b.String(), nil
}

// parseCodexHookStateKey splits a [hooks.state] key of a pre_tool_use hook.
// The source comes first and may itself contain colons, as a Windows path
// does, so the key is split from the end.
func parseCodexHookStateKey(key string) (source string, group int, handler string, ok bool) {
	parts := strings.Split(key, ":")
	if len(parts) < 4 || parts[len(parts)-3] != "pre_tool_use" {
		return "", 0, "", false
	}
	group, err := strconv.Atoi(parts[len(parts)-2])
	if err != nil || group < 0 {
		return "", 0, "", false
	}
	return strings.Join(parts[:len(parts)-3], ":"), group, parts[len(parts)-1], true
}

// checkCodexHookForms fails on a key/value line that defines hooks or their
// records without a table header, such as PreToolUse = [...] under [hooks] or
// "<key>" = { trusted_hash = ... } under [hooks.state]: renumbering follows
// headers only, and would miss them.
func checkCodexHookForms(seg codexSegment) error {
	if !seg.array && len(seg.key) > len(codexHookState) {
		return nil // inside a record or another table below hooks
	}
	if seg.array {
		return nil // keys of a [[...]] element stay inside it
	}
	for _, trimmed := range seg.assignments {
		key, _, err := parseTOMLKey(trimmed)
		if err != nil {
			return fmt.Errorf("cannot read %q: %w", trimmed, err)
		}
		full := append(slices.Clone(seg.key), key...)
		for _, prefix := range [][]string{codexHooksArray, codexHookState} {
			if len(full) >= len(prefix) && slices.Equal(full[:len(prefix)], prefix) {
				return fmt.Errorf("%q defines hooks without a table header", trimmed)
			}
		}
	}
	return nil
}

// checkCodexAppend rejects existing definitions that would conflict with a
// new PreToolUse array-of-tables header.
func checkCodexAppend(text string) error {
	segments, err := splitCodexSegments(text)
	if err != nil {
		return err
	}
	foundArray := false
	for _, seg := range segments {
		if len(seg.key) >= len(codexHooksArray) && slices.Equal(seg.key[:len(codexHooksArray)], codexHooksArray) {
			if len(seg.key) == len(codexHooksArray) && seg.array {
				foundArray = true
			} else if !foundArray || len(seg.key) == len(codexHooksArray) {
				return fmt.Errorf("cannot append a PreToolUse hook to %s; use [[hooks.PreToolUse]] tables or register the hook by hand", strings.Join(seg.key, "."))
			}
		}
		if seg.array || len(seg.key) > 1 {
			continue
		}
		for _, line := range seg.assignments {
			key, _, err := parseTOMLKey(line)
			if err != nil {
				return err
			}
			full := append(slices.Clone(seg.key), key...)
			if slices.Equal(full, codexHooksArray[:1]) ||
				(len(full) >= len(codexHooksArray) && slices.Equal(full[:len(codexHooksArray)], codexHooksArray)) {
				return fmt.Errorf("cannot append a PreToolUse hook to %s; use [[hooks.PreToolUse]] tables or register the hook by hand", strings.Join(full, "."))
			}
		}
	}
	return nil
}

// codexCommand returns the string value of the segment's command key, or ""
// when it has none.
func codexCommand(seg codexSegment) (string, error) {
	for _, trimmed := range seg.assignments {
		key, rest, err := parseTOMLKey(trimmed)
		if err != nil {
			return "", fmt.Errorf("cannot read %q in the policygate block: %w", trimmed, err)
		}
		if !slices.Equal(key, []string{"command"}) {
			continue
		}
		rest = strings.TrimLeft(rest, " \t")
		if !strings.HasPrefix(rest, "=") {
			return "", fmt.Errorf("cannot read %q in the policygate block: expected =", trimmed)
		}
		value, _, err := parseTOMLString(strings.TrimLeft(rest[1:], " \t"))
		if err != nil {
			return "", fmt.Errorf("cannot read %q in the policygate block: %w", trimmed, err)
		}
		return value, nil
	}
	return "", nil
}

// parseTOMLHeader parses a [table] or [[array]] header line, which may end in
// a comment.
func parseTOMLHeader(line string) (key []string, array bool, err error) {
	if !strings.HasPrefix(line, "[") {
		return nil, false, errors.New("not a table header")
	}
	open, closing := "[", "]"
	if strings.HasPrefix(line, "[[") {
		open, closing, array = "[[", "]]", true
	}
	key, rest, err := parseTOMLKey(line[len(open):])
	if err != nil {
		return nil, false, err
	}
	rest = strings.TrimLeft(rest, " \t")
	if !strings.HasPrefix(rest, closing) {
		return nil, false, errors.New("not a table header")
	}
	if err := checkLineEnd(rest[len(closing):]); err != nil {
		return nil, false, err
	}
	return key, array, nil
}

// parseTOMLKey parses a possibly dotted key at the start of s and returns its
// parts, unquoted, with the rest of s.
func parseTOMLKey(s string) ([]string, string, error) {
	var parts []string
	for {
		s = strings.TrimLeft(s, " \t")
		var part string
		switch {
		case strings.HasPrefix(s, `"`), strings.HasPrefix(s, "'"):
			value, rest, err := parseTOMLString(s)
			if err != nil {
				return nil, "", err
			}
			part, s = value, rest
		default:
			n := 0
			for n < len(s) && isBareKeyByte(s[n]) {
				n++
			}
			if n == 0 {
				return nil, "", errors.New("expected a key")
			}
			part, s = s[:n], s[n:]
		}
		parts = append(parts, part)
		rest := strings.TrimLeft(s, " \t")
		if !strings.HasPrefix(rest, ".") {
			return parts, s, nil
		}
		s = rest[1:]
	}
}

func isBareKeyByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// parseTOMLString parses a single-line basic or literal string at the start of
// s and returns its value with the rest of s.
func parseTOMLString(s string) (string, string, error) {
	if strings.HasPrefix(s, `"""`) || strings.HasPrefix(s, "'''") {
		return "", "", errors.New("multi-line strings are not supported here")
	}
	switch {
	case strings.HasPrefix(s, "'"):
		end := strings.IndexByte(s[1:], '\'')
		if end < 0 {
			return "", "", errors.New("unterminated string")
		}
		return s[1 : 1+end], s[2+end:], nil
	case strings.HasPrefix(s, `"`):
		for i := 1; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case '"':
				value, err := strconv.Unquote(s[:i+1])
				if err != nil {
					return "", "", fmt.Errorf("invalid string: %w", err)
				}
				return value, s[i+1:], nil
			}
		}
		return "", "", errors.New("unterminated string")
	}
	return "", "", errors.New("expected a string")
}

// checkLineEnd accepts what may follow a complete header or value: blanks and
// an optional comment.
func checkLineEnd(s string) error {
	s = strings.TrimSpace(s)
	if s != "" && !strings.HasPrefix(s, "#") {
		return fmt.Errorf("unexpected %q", s)
	}
	return nil
}

// codexValue tracks the parts of a TOML value that can span lines.
type codexValue struct {
	depth int
	quote byte
	multi bool
}

func (v codexValue) open() bool {
	return v.depth != 0 || v.quote != 0
}

// scan follows strings and containers without interpreting their contents.
func (v *codexValue) scan(line string) error {
	for i := 0; i < len(line); i++ {
		c := line[i]
		if v.quote != 0 {
			switch {
			case v.quote == '"' && c == '\\':
				i++
			case c == v.quote && !v.multi:
				v.quote = 0
			case c == v.quote && i+2 < len(line) && line[i+1] == c && line[i+2] == c:
				i += 2
				for i+1 < len(line) && line[i+1] == c {
					i++
				}
				v.quote, v.multi = 0, false
			}
			continue
		}
		switch c {
		case '#':
			return nil
		case '"', '\'':
			v.quote = c
			if i+2 < len(line) && line[i+1] == c && line[i+2] == c {
				v.multi = true
				i += 2
			}
		case '[', '{':
			v.depth++
		case ']', '}':
			v.depth--
			if v.depth < 0 {
				return errors.New("unexpected closing bracket")
			}
		}
	}
	if v.quote != 0 && !v.multi {
		return errors.New("unterminated string")
	}
	return nil
}

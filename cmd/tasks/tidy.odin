// Shape checks for src/, cmd/ and tests/. task check and task check:fast run
// them before compiling.
//
// PROC_LINES_MAX_SRC and PROC_LINES_MAX_CMD are the longest procedure in each
// tree, counted from the proc line through its closing brace. They only go down:
// a longer procedure fails, and so does a ceiling the longest no longer reaches.
package main

import "base:runtime"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:sync"
import "core:unicode/utf8"
import ast "core:odin/ast"
import parser "core:odin/parser"
import "core:odin/tokenizer"

// Measured on the tree this check accepts. Lower these when a long procedure
// is split. The target is 70 lines, reached by the ratchet.
PROC_LINES_MAX_SRC :: 130
PROC_LINES_MAX_CMD :: 151

LINE_COLUMNS_MAX :: 120

Note :: struct {
	line:    int,
	message: string,
}

Proc_Span :: struct {
	path:  string,
	line:  int,
	name:  string,
	lines: int,
}

Finding :: struct {
	path:    string,
	line:    int,
	message: string,
}

tidy_command :: proc(arguments: []string) -> int {
	if len(arguments) != 0 {
		return fail("tidy takes no arguments")
	}
	notes := tidy_repository(root_directory())
	for note in notes {
		fmt.eprintfln("%s:%d: %s", note.path, note.line, note.message)
	}
	return 1 if len(notes) > 0 else 0
}

tidy_repository :: proc(root: string) -> []Finding {
	notes: [dynamic]Finding
	src_spans, cmd_spans: [dynamic]Proc_Span
	for tree in ([]string{"src", "cmd", "tests"}) {
		walker := os.walker_create(fmt.tprintf("%s/%s", root, tree))
		defer os.walker_destroy(&walker)
		for info in os.walker_walk(&walker) {
			if _, err := os.walker_error(&walker); err != nil {
				note_add(&notes, tree, 1, "cannot walk this tree")
				break
			}
			if info.type != .Regular {
				continue
			}
			relative := tidy_relative(root, info.fullpath)
			data, read_err := os.read_entire_file(info.fullpath, context.allocator)
			if read_err != nil {
				note_add(&notes, relative, 1, "cannot read this file")
				delete(relative)
				continue
			}
			if tidy_binary(data) {
				delete(data)
				delete(relative)
				continue
			}
			tidy_file(relative, string(data), &notes, &src_spans, &cmd_spans)
			delete(data)
			delete(relative)
		}
	}
	tidy_apply_ceiling(&notes, root, src_spans[:], PROC_LINES_MAX_SRC, "PROC_LINES_MAX_SRC")
	tidy_apply_ceiling(&notes, root, cmd_spans[:], PROC_LINES_MAX_CMD, "PROC_LINES_MAX_CMD")
	spans_free(src_spans[:])
	spans_free(cmd_spans[:])
	delete(src_spans)
	delete(cmd_spans)
	return notes[:]
}

tidy_file :: proc(
	path, text: string,
	notes: ^[dynamic]Finding,
	src_spans, cmd_spans: ^[dynamic]Proc_Span,
) {
	tidy_shape(path, text, notes)
	tidy_columns(path, text, notes)
	tidy_attribution(path, text, notes)
	if strings.has_prefix(path, "src/") {
		tidy_banned_src(path, text, notes)
	}
	if !strings.has_suffix(path, ".odin") {
		return
	}
	src := strings.has_prefix(path, "src/")
	cmd := strings.has_prefix(path, "cmd/")
	if !src && !cmd {
		return
	}
	spans, parsed := tidy_procedure_spans(path, text)
	if !parsed {
		note_add(notes, path, 1, "parser rejected this file")
		spans_free(spans)
		delete(spans)
		return
	}
	destination := src_spans if src else cmd_spans
	append(destination, ..spans)
	delete(spans)
}

tidy_apply_ceiling :: proc(
	notes: ^[dynamic]Finding,
	root: string,
	spans: []Proc_Span,
	ceiling: int,
	ceiling_name: string,
) {
	longest := 0
	for span in spans {
		if span.lines > longest {
			longest = span.lines
		}
		if span.lines <= ceiling {
			continue
		}
		if span.name == "" {
			note_add(notes, span.path, span.line, fmt.tprintf("procedure is %d lines", span.lines))
		} else {
			note_add(
				notes,
				span.path,
				span.line,
				fmt.tprintf("procedure %s is %d lines", span.name, span.lines),
			)
		}
	}
	if ceiling > longest {
		note_add(
			notes,
			"cmd/tasks/tidy.odin",
			tidy_constant_line(root, ceiling_name),
			fmt.tprintf("lower %s to %d", ceiling_name, longest),
		)
	}
}

// Longest procedures in one file. ok is false when the parser rejects the file.
// The returned spans own their path and name strings.
tidy_procedure_spans :: proc(path, text: string) -> (spans: []Proc_Span, ok: bool) {
	sync.mutex_lock(&tidy_parse_mu)
	defer sync.mutex_unlock(&tidy_parse_mu)
	tidy_parse_errors = 0

	caller := context.allocator
	local: [dynamic]Proc_Span
	local.allocator = caller
	gather := Gather {
		caller = caller,
		path = path,
		spans = &local,
		names = make(map[rawptr]string),
	}
	context.allocator = context.temp_allocator
	file := ast.new_from_positions(ast.File, tokenizer.Pos{}, tokenizer.Pos{})
	file.src = text
	file.fullpath = path
	parse := parser.default_parser()
	parse.err = tidy_parse_on_error
	parse.warn = tidy_parse_on_warn
	parsed := parser.parse_file(&parse, file)
	failed := !parsed || file.syntax_error_count > 0 || tidy_parse_errors > 0
	if !failed {
		visitor := ast.Visitor {
			visit = tidy_visit,
			data = &gather,
		}
		ast.walk(&visitor, file)
	}
	context.allocator = caller
	delete(gather.names)
	if failed {
		spans_free(local[:])
		delete(local)
		return nil, false
	}
	owned := make([]Proc_Span, len(local))
	copy(owned, local[:])
	delete(local)
	return owned, true
}

Gather :: struct {
	caller: runtime.Allocator,
	path:   string,
	spans:  ^[dynamic]Proc_Span,
	names:  map[rawptr]string,
}

tidy_visit :: proc(visitor: ^ast.Visitor, node: ^ast.Node) -> ^ast.Visitor {
	if node == nil {
		return nil
	}
	gather := cast(^Gather)visitor.data
	if decl, is_decl := node.derived.(^ast.Value_Decl); is_decl {
		for value, index in decl.values {
			lit, is_lit := value.derived.(^ast.Proc_Lit)
			if !is_lit || index >= len(decl.names) {
				continue
			}
			ident, named := decl.names[index].derived.(^ast.Ident)
			if named {
				gather.names[rawptr(lit)] = ident.name
			}
		}
	}
	lit, is_lit := node.derived.(^ast.Proc_Lit)
	if !is_lit || lit.body == nil {
		return visitor
	}
	append(gather.spans, Proc_Span {
		path = strings.clone(gather.path, gather.caller),
		line = lit.pos.line,
		name = strings.clone(gather.names[rawptr(lit)], gather.caller),
		lines = lit.end.line - lit.pos.line + 1,
	})
	return visitor
}

tidy_parse_mu: sync.Mutex
tidy_parse_errors: int

tidy_parse_on_error :: proc(pos: tokenizer.Pos, message: string, args: ..any) {
	tidy_parse_errors += 1
	_, _, _ = pos, message, args
}

tidy_parse_on_warn :: proc(pos: tokenizer.Pos, message: string, args: ..any) {
	_, _, _ = pos, message, args
}

tidy_overlong :: proc(spans: []Proc_Span, ceiling: int) -> []Note {
	notes: [dynamic]Note
	for span in spans {
		if span.lines <= ceiling {
			continue
		}
		if span.name == "" {
			note_text(&notes, span.line, fmt.tprintf("procedure is %d lines", span.lines))
		} else {
			note_text(&notes, span.line, fmt.tprintf("procedure %s is %d lines", span.name, span.lines))
		}
	}
	return notes[:]
}

// high when ceiling is above the longest procedure, including when there are none.
tidy_ceiling_high :: proc(longest, ceiling: int, ceiling_name: string) -> (message: string, high: bool) {
	if ceiling <= longest {
		return "", false
	}
	return strings.clone(fmt.tprintf("lower %s to %d", ceiling_name, longest)), true
}

// 120 code points. A URL, or one string literal that accounts for the excess, stays.
tidy_columns :: proc(path, text: string, notes: ^[dynamic]Finding) {
	tokens, tokenized := tidy_odin_tokens(path, text)
	defer delete(tokens)
	if !tokenized {
		note_add(notes, path, 1, "tokenizer rejected this file")
	}
	lines := tidy_lines(text)
	defer delete(lines)
	for line in lines {
		columns := utf8.rune_count(line.text)
		if columns <= LINE_COLUMNS_MAX {
			continue
		}
		if strings.contains(line.text, "://") {
			continue
		}
		if tokenized && tidy_string_accounts_for(text, tokens, line, columns) {
			continue
		}
		note_add(notes, path, line.number, fmt.tprintf("line is %d columns", columns))
	}
}

tidy_string_accounts_for :: proc(text: string, tokens: []Token_Span, line: Line, columns: int) -> bool {
	found: Token_Span
	count := 0
	for token in tokens {
		if token.kind != .String || token.end <= line.start || token.start >= line.end {
			continue
		}
		count += 1
		found = token
	}
	if count != 1 {
		return false
	}
	overlap_start := max(found.start, line.start)
	overlap_end := min(found.end, line.end)
	if overlap_start > overlap_end || overlap_end > len(text) {
		return false
	}
	rest := columns - utf8.rune_count(text[overlap_start:overlap_end])
	return rest <= LINE_COLUMNS_MAX
}

// A tab indents and spaces after it only align. Mixed indentation is a space
// before a tab, or an Odin code line indented with spaces. Bytes inside a
// comment or a string are the comment's or the string's.
tidy_shape :: proc(path, text: string, notes: ^[dynamic]Finding) {
	tokens, _ := tidy_odin_tokens(path, text)
	defer delete(tokens)
	lines := tidy_lines(text)
	defer delete(lines)
	for line in lines {
		if strings.contains(line.text, "\r") {
			note_add(notes, path, line.number, "CR character")
		}
		if tidy_trailing(line.text) {
			note_add(notes, path, line.number, "trailing whitespace")
		}
		if tidy_mixed_indent(path, tokens, line) {
			note_add(notes, path, line.number, "mixed indentation")
		}
	}
	if len(text) == 0 || text[len(text) - 1] != '\n' {
		number := 1 if len(lines) == 0 else lines[len(lines) - 1].number
		note_add(notes, path, number, "file does not end in a newline")
	}
}

// FIXME and when ODIN_DEBUG are banned in src/ only. A context.allocator
// default is not banned.
tidy_banned_src :: proc(path, text: string, notes: ^[dynamic]Finding) {
	lines := tidy_lines(text)
	defer delete(lines)
	for line in lines {
		if strings.contains(line.text, "FIXME") {
			note_add(notes, path, line.number, "FIXME")
		}
		if strings.contains(line.text, "when ODIN_DEBUG") {
			note_add(notes, path, line.number, "when ODIN_DEBUG")
		}
	}
}

tidy_attribution :: proc(path, text: string, notes: ^[dynamic]Finding) {
	lines := tidy_lines(text)
	defer delete(lines)
	co_author := "Co-authored-" + "by"
	generated := "Generated " + "with"
	for line in lines {
		if tidy_has_ascii_ci(line.text, co_author) {
			note_add(notes, path, line.number, "co-author trailer")
		}
		if tidy_has_ascii_ci(line.text, generated) {
			note_add(notes, path, line.number, "generated-with line")
		}
	}
}

Line :: struct {
	number:     int,
	start, end: int,
	text:       string,
}

tidy_lines :: proc(text: string) -> []Line {
	lines: [dynamic]Line
	start := 0
	number := 1
	for index in 0 ..< len(text) {
		if text[index] != '\n' {
			continue
		}
		append(&lines, Line{number, start, index, text[start:index]})
		start = index + 1
		number += 1
	}
	if start < len(text) {
		append(&lines, Line{number, start, len(text), text[start:]})
	}
	return lines[:]
}

Token_Span :: struct {
	kind:       tokenizer.Token_Kind,
	start, end: int,
}

tidy_odin_tokens :: proc(path, text: string) -> (tokens: []Token_Span, ok: bool) {
	if !strings.has_suffix(path, ".odin") {
		return nil, true
	}
	return tidy_tokens(text)
}

tidy_tokens :: proc(text: string) -> (tokens: []Token_Span, ok: bool) {
	tok: tokenizer.Tokenizer
	tokenizer.init(&tok, text, "", tidy_parse_on_warn)
	found: [dynamic]Token_Span
	steps := 0
	limit := len(text) + 2
	for {
		token := tokenizer.scan(&tok)
		steps += 1
		if token.kind == .EOF || steps > limit {
			break
		}
		if token.kind == .Comment || token.kind == .String {
			start := token.pos.offset
			append(&found, Token_Span{token.kind, start, start + len(token.text)})
		}
	}
	if tok.error_count > 0 || steps > limit {
		delete(found)
		return nil, false
	}
	return found[:], true
}

tidy_mixed_indent :: proc(path: string, tokens: []Token_Span, line: Line) -> bool {
	indent := tidy_indent(line.text)
	if len(indent) == 0 || tidy_inside_token(tokens, line) {
		return false
	}
	if tidy_space_before_tab(indent) {
		return true
	}
	return strings.has_suffix(path, ".odin") && tidy_only_spaces(indent)
}

tidy_inside_token :: proc(tokens: []Token_Span, line: Line) -> bool {
	column := tidy_first_code(line.text)
	if column < 0 {
		return false
	}
	offset := line.start + column
	for token in tokens {
		if token.kind != .Comment && token.kind != .String {
			continue
		}
		if offset > token.start && offset < token.end {
			return true
		}
	}
	return false
}

tidy_indent :: proc(text: string) -> string {
	index := 0
	for index < len(text) && (text[index] == ' ' || text[index] == '\t') {
		index += 1
	}
	return text[:index]
}

tidy_first_code :: proc(text: string) -> int {
	for index in 0 ..< len(text) {
		if text[index] != ' ' && text[index] != '\t' && text[index] != '\r' {
			return index
		}
	}
	return -1
}

tidy_space_before_tab :: proc(indent: string) -> bool {
	saw_space := false
	for byte in indent {
		if byte == ' ' {
			saw_space = true
		} else if byte == '\t' && saw_space {
			return true
		}
	}
	return false
}

tidy_only_spaces :: proc(indent: string) -> bool {
	if len(indent) == 0 {
		return false
	}
	for byte in indent {
		if byte != ' ' {
			return false
		}
	}
	return true
}

tidy_trailing :: proc(text: string) -> bool {
	if len(text) == 0 {
		return false
	}
	last := text[len(text) - 1]
	return last == ' ' || last == '\t'
}

tidy_binary :: proc(data: []u8) -> bool {
	for byte in data {
		if byte == 0 {
			return true
		}
	}
	return false
}

tidy_relative :: proc(root, path: string) -> string {
	prefix := fmt.tprintf("%s/", root)
	if strings.has_prefix(path, prefix) {
		return strings.clone(path[len(prefix):])
	}
	return strings.clone(path)
}

tidy_constant_line :: proc(root, name: string) -> int {
	path := fmt.tprintf("%s/cmd/tasks/tidy.odin", root)
	data, err := os.read_entire_file(path, context.allocator)
	if err != nil {
		return 1
	}
	defer delete(data)
	lines := tidy_lines(string(data))
	defer delete(lines)
	needle := fmt.tprintf("%s ::", name)
	for line in lines {
		if strings.contains(line.text, needle) {
			return line.number
		}
	}
	return 1
}

tidy_has_ascii_ci :: proc(text, needle: string) -> bool {
	if len(needle) == 0 || len(text) < len(needle) {
		return false
	}
	last := len(text) - len(needle)
	for start in 0 ..< last + 1 {
		matched := true
		for index in 0 ..< len(needle) {
			left := text[start + index]
			right := needle[index]
			if left >= 'A' && left <= 'Z' {
				left += 'a' - 'A'
			}
			if right >= 'A' && right <= 'Z' {
				right += 'a' - 'A'
			}
			if left != right {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

note_add :: proc(notes: ^[dynamic]Finding, path: string, line: int, message: string) {
	append(notes, Finding{strings.clone(path), line, strings.clone(message)})
}

note_text :: proc(notes: ^[dynamic]Note, line: int, message: string) {
	append(notes, Note{line, strings.clone(message)})
}

spans_free :: proc(spans: []Proc_Span) {
	for span in spans {
		delete(span.path)
		delete(span.name)
	}
}

notes_free :: proc(notes: []Note) {
	for note in notes {
		delete(note.message)
	}
	delete(notes)
}

findings_free :: proc(notes: []Finding) {
	for note in notes {
		delete(note.path)
		delete(note.message)
	}
	delete(notes)
}

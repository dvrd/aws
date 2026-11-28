package main

import "core:strings"
import "core:testing"

// Unit tests of cmd/tasks/tidy.odin. Each check accepts a clean sample and
// rejects a planted one. The procedure ratchet fails in both directions.

@(test)
tidy_lines_accept_120_columns_and_reject_121 :: proc(t: ^testing.T) {
	clean := strings.repeat("a", LINE_COLUMNS_MAX)
	defer delete(clean)
	wide := strings.repeat("b", LINE_COLUMNS_MAX + 1)
	defer delete(wide)
	clean_line := fmt_line(clean)
	defer delete(clean_line)
	ok := tidy_column_notes(clean_line)
	defer findings_free(ok)
	testing.expect_value(t, len(ok), 0)
	wide_line := fmt_line(wide)
	defer delete(wide_line)
	bad := tidy_column_notes(wide_line)
	defer findings_free(bad)
	testing.expect_value(t, len(bad), 1)
	testing.expect_value(t, bad[0].line, 1)
	testing.expect(t, strings.contains(bad[0].message, "121"))
}

@(test)
tidy_lines_keep_a_url_and_a_single_string_literal :: proc(t: ^testing.T) {
	body := strings.repeat("c", 80)
	defer delete(body)
	url_text := strings.concatenate({body, " https://example.com/path"})
	defer delete(url_text)
	url := fmt_line(url_text)
	defer delete(url)
	kept := tidy_column_notes(url)
	defer findings_free(kept)
	testing.expect_value(t, len(kept), 0)

	vector := strings.repeat("d", 130)
	defer delete(vector)
	quoted_text := strings.concatenate({"\tx := \"", vector, "\""})
	defer delete(quoted_text)
	quoted := fmt_line(quoted_text)
	defer delete(quoted)
	one := tidy_column_notes(quoted)
	defer findings_free(one)
	testing.expect_value(t, len(one), 0)

	code := strings.repeat("e", 121)
	defer delete(code)
	still_text := strings.concatenate({"\t", code, " := \"z\""})
	defer delete(still_text)
	still := fmt_line(still_text)
	defer delete(still)
	rejected := tidy_column_notes(still)
	defer findings_free(rejected)
	testing.expect_value(t, len(rejected), 1)
}

@(test)
tidy_shape_accepts_tabs_and_rejects_the_planted_faults :: proc(t: ^testing.T) {
	clean := tidy_shape_notes("sample.odin", "package p\n\tx := 1\n\t   y := 2\n")
	defer findings_free(clean)
	testing.expect_value(t, len(clean), 0)

	mixed := tidy_shape_notes("sample.odin", "package p\n \tx := 1\n")
	defer findings_free(mixed)
	testing.expect(t, finding_is(mixed, 2, "mixed indentation"))

	spaces := tidy_shape_notes("sample.odin", "package p\n    x := 1\n")
	defer findings_free(spaces)
	testing.expect(t, finding_is(spaces, 2, "mixed indentation"))

	prose := tidy_shape_notes("notes.md", "package p\n    not odin\n")
	defer findings_free(prose)
	testing.expect_value(t, len(prose), 0)

	trailing := tidy_shape_notes("sample.odin", "package p\n\tx := 1 \n")
	defer findings_free(trailing)
	testing.expect(t, finding_is(trailing, 2, "trailing whitespace"))

	bare := tidy_shape_notes("sample.odin", "package p\n\tx := 1")
	defer findings_free(bare)
	testing.expect(t, finding_is(bare, 2, "file does not end in a newline"))

	cr := tidy_shape_notes("sample.odin", "package p\r\n\tx := 1\n")
	defer findings_free(cr)
	testing.expect(t, finding_is(cr, 1, "CR character"))
}

@(test)
tidy_src_bans_fixme_and_debug_and_keeps_allocator_defaults :: proc(t: ^testing.T) {
	clean := tidy_banned_notes("src/sample.odin", "package p\n\tx := context.allocator\n")
	defer findings_free(clean)
	testing.expect_value(t, len(clean), 0)

	fixme := tidy_banned_notes("src/sample.odin", "package p\n\t// FIXME later\n")
	defer findings_free(fixme)
	testing.expect(t, finding_is(fixme, 2, "FIXME"))

	debug := tidy_banned_notes("src/sample.odin", "package p\n\twhen ODIN_DEBUG {\n\t}\n")
	defer findings_free(debug)
	testing.expect(t, finding_is(debug, 2, "when ODIN_DEBUG"))
}

@(test)
tidy_attribution_rejects_a_trailer_and_a_generated_line :: proc(t: ^testing.T) {
	clean := tidy_credit_notes("package p\n\tx := 1\n")
	defer findings_free(clean)
	testing.expect_value(t, len(clean), 0)

	trailer := "Co-authored-" + "by: Ada <ada@example.test>\n"
	credited := tidy_credit_notes(trailer)
	defer findings_free(credited)
	testing.expect(t, finding_is(credited, 1, "co-author trailer"))

	generated := "Generated " + "with a tool\n"
	tool := tidy_credit_notes(generated)
	defer findings_free(tool)
	testing.expect(t, finding_is(tool, 1, "generated-with line"))
}

@(test)
tidy_procedures_match_a_ceiling_and_fail_both_ways :: proc(t: ^testing.T) {
	source := "package p\nok :: proc() {\n\tx := 1\n}\n"
	spans, parsed := tidy_procedure_spans("src/p.odin", source)
	defer delete(spans)
	defer spans_free(spans)
	testing.expect(t, parsed)
	testing.expect_value(t, len(spans), 1)
	testing.expect_value(t, spans[0].name, "ok")
	testing.expect_value(t, spans[0].lines, 3)

	at_ceiling := tidy_overlong(spans, 3)
	defer notes_free(at_ceiling)
	testing.expect_value(t, len(at_ceiling), 0)
	_, at_high := tidy_ceiling_high(3, 3, "PROC_LINES_MAX_SRC")
	testing.expect(t, !at_high)

	too_long := tidy_overlong(spans, 2)
	defer notes_free(too_long)
	testing.expect_value(t, len(too_long), 1)
	testing.expect_value(t, too_long[0].line, 2)
	testing.expect_value(t, too_long[0].message, "procedure ok is 3 lines")

	lower, high := tidy_ceiling_high(3, 4, "PROC_LINES_MAX_SRC")
	defer delete(lower)
	testing.expect(t, high)
	testing.expect_value(t, lower, "lower PROC_LINES_MAX_SRC to 3")

	_, rejected := tidy_procedure_spans("src/p.odin", "this is not odin\n")
	testing.expect(t, !rejected)
}

fmt_line :: proc(text: string) -> string {
	return strings.concatenate({text, "\n"})
}

tidy_column_notes :: proc(text: string) -> []Finding {
	notes: [dynamic]Finding
	tidy_columns("sample.odin", text, &notes)
	return notes[:]
}

tidy_shape_notes :: proc(path, text: string) -> []Finding {
	notes: [dynamic]Finding
	tidy_shape(path, text, &notes)
	return notes[:]
}

tidy_banned_notes :: proc(path, text: string) -> []Finding {
	notes: [dynamic]Finding
	tidy_banned_src(path, text, &notes)
	return notes[:]
}

tidy_credit_notes :: proc(text: string) -> []Finding {
	notes: [dynamic]Finding
	tidy_attribution("src/sample.odin", text, &notes)
	return notes[:]
}

finding_is :: proc(notes: []Finding, line: int, message: string) -> bool {
	for note in notes {
		if note.line == line && note.message == message {
			return true
		}
	}
	return false
}

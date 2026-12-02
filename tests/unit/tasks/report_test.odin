package main

import "core:os"
import "core:strings"
import "core:testing"
import "core:time"

// Unit tests of cmd/tasks/report.odin: parsing what steps log, and what the report shows.
@(test)
odin_state_lines_name_the_test_and_its_state :: proc(t: ^testing.T) {
	line := "[INFO ] --- [2026-11-29 15:44:00] Test #2 aws.signed_requests_match changed state to Running."
	name, state, ok := odin_state(line)
	testing.expect(t, ok)
	testing.expect_value(t, name, "aws.signed_requests_match")
	testing.expect_value(t, state, "Running")
	_, state, _ = odin_state("[INFO ] --- [time] Test #10 main.x changed state to Failed.")
	testing.expect_value(t, state, "Failed")
	for other in ([]string{
		"[INFO ] --- [time] Starting test runner with 3 threads.",
		"Finished 3 tests in 649µs. All tests were successful.",
		"the peer changed state to closed",
		"",
	}) {
		_, _, parsed := odin_state(other)
		testing.expect(t, !parsed, other)
	}
}

@(test)
a_step_follows_its_tests_and_progress :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	step: Report_Step
	start := time.tick_now()
	report_line(&step, "[INFO ] --- [t] Test #0 aws.fast changed state to Running.", start)
	report_line(&step, "[INFO ] --- [t] Test #1 aws.slow changed state to Running.", start)
	testing.expect_value(t, len(step.running), 2)
	report_line(&step, "[INFO ] --- [t] Test #0 aws.fast changed state to Successful.", start)
	report_line(&step, "[INFO ] --- [t] Test #1 aws.slow changed state to Failed.", start)
	testing.expect_value(t, step.done, 2)
	testing.expect_value(t, len(step.running), 0)
	testing.expect_value(t, len(step.failures), 1)
	testing.expect_value(t, step.failures[0], "aws.slow")
	report_line(&step, "progress: case 3/4 oversize", start)
	testing.expect_value(t, step.phase, "case 3/4 oversize")
}

@(test)
the_live_view_shows_slow_tests_with_their_timers :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	start := time.tick_now()
	step := Report_Step {
		name    = "tests/integration",
		started = start,
		phase   = "odin test tests/integration",
		done    = 3,
		total   = 10,
	}
	append(&step.running, Report_Test{name = "aws.fresh", started = start})
	append(&step.running, Report_Test{name = "aws.stuck", started = start})
	later := time.tick_add(start, 5 * time.Second)
	step.running[0].started = time.tick_add(start, 4 * time.Second) // 1 s old: not slow yet
	lines := step_lines(&step, later, "*")
	testing.expect_value(t, len(lines), 3)
	testing.expect_value(t, lines[0], "  * tests/integration  3/10  5.0s  · odin test tests/integration")
	testing.expect_value(t, lines[1], "      * aws.stuck  5.0s")
	testing.expect_value(t, lines[2], "      + 1 more running")
	testing.expect_value(t, running_text(step.running[:], later), "aws.fresh (1.0s), aws.stuck (5.0s)")
	// Before its first test a suite is compiling.
	waiting := Report_Step{name = "tests/fuzz", started = start, phase = "odin test tests/fuzz", total = 4}
	compiling := "  * tests/fuzz  0/4  5.0s  · compiling (odin test tests/fuzz)"
	testing.expect_value(t, step_lines(&waiting, later, "*")[0], compiling)
}

@(test)
a_failure_tail_keeps_what_explains_it :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	work, created := work_directory("report-tail")
	testing.expect(t, created)
	defer os.remove_all(work)
	path := strings.concatenate({work, "/step.log"})
	text := `[INFO ] --- [t] Starting test runner with 5 threads. Set with -define:ODIN_TEST_THREADS=n.
[INFO ] --- [t] Test #0 aws.x changed state to Running.
[ERROR] --- [t] [x_test.odin:3:x()] the signature differs

Finished 1 test in 1ms. 1 test failed.
`
	testing.expect(t, os.write_entire_file(path, text) == nil)
	tail := report_tail(path, 40)
	testing.expect_value(t, len(tail), 2)
	testing.expect_value(t, tail[0], "[ERROR] --- [t] [x_test.odin:3:x()] the signature differs")
	testing.expect_value(t, len(report_tail(path, 1)), 1)
}

@(test)
durations_read_at_a_glance :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	testing.expect_value(t, duration_text(850 * time.Millisecond), "850ms")
	testing.expect_value(t, duration_text(4200 * time.Millisecond), "4.2s")
	testing.expect_value(t, duration_text(185 * time.Second), "3m05s")
}

@(test)
lines_are_cut_to_the_terminal_width :: proc(t: ^testing.T) {
	testing.expect_value(t, line_fit("⠹ abcdef", 4), "⠹ ab")
	testing.expect_value(t, line_fit("short", 40), "short")
}

@(test)
steps_belong_to_sections :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	testing.expect_value(t, suite_section("tests/unit"), "unit")
	testing.expect_value(t, suite_section("tests/unit/tasks"), "unit")
	testing.expect_value(t, suite_section("tests/integration/qualify"), "integration")
	testing.expect_value(t, command_section("build"), "setup")
	testing.expect_value(t, command_section("native-errors"), "e2e")
	testing.expect_value(t, command_section("version"), "")
	testing.expect(t, command_reported("check") && command_reported("fuzz") && command_reported("ses-http2"))
	testing.expect(t, !command_reported("version") && !command_reported("probe"))
}

@(test)
suites_run_cheapest_section_first :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	testing.expect(t, suite_before({relative = "tests/unit/tasks"}, {relative = "tests/conformance"}))
	testing.expect(t, suite_before({relative = "tests/unit"}, {relative = "tests/unit/tasks"}))
	testing.expect(t, suite_before({relative = "tests/stress"}, {relative = "tests/qualification/probe"}))
	testing.expect(t, suite_before({relative = "tests/qualification/probe"}, {relative = "tests/zzz"}))
}

@(test)
a_child_is_described_by_what_it_does :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	suite := []string{"/x/odin", "test", "/tmp/w/repository/tests/unit", "-vet"}
	testing.expect_value(t, command_describe(suite), "odin test tests/unit")
	testing.expect_value(t, command_describe({"odin", "build", "/tmp/w/compiled/3"}), "odin build 3")
	testing.expect_value(t, command_describe({"/usr/bin/openssl", "dgst"}), "openssl")
	testing.expect_value(t, command_describe({}), "")
}

@(test)
messages_reach_a_capture_instead_of_the_terminal :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	captured := strings.builder_make()
	report_capture = &captured
	defer report_capture = nil
	testing.expect_value(t, fail("cannot %s", "stage"), 1)
	say("progress: %d", 3)
	complain("problem")
	testing.expect_value(t, strings.to_string(captured), "tasks: cannot stage\nprogress: 3\nproblem\n")
}

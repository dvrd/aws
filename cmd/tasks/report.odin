package main

import "core:fmt"
import "core:mem/virtual"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:terminal"
import "core:time"

// Progress of check, test, fuzz and the steps check runs. Every step (a test suite,
// an e2e program, a setup command) writes all of its output to its own log under
// build/test-output/, and the reporter reads it back: Odin's test runner logs each
// test's state changes, a program prints "progress: <what>" lines, and the runner's
// own messages go through say and fail. On a terminal it redraws a live view: the
// running step with a spinner, its timer and what it is doing, and each test slower
// than REPORT_SLOW with its own timer (Odin's runner holds a test's log lines until
// the test ends, so a running test has no message to show). Elsewhere it prints one line per
// finished step and, every REPORT_HEARTBEAT, what is still running. A failed step
// prints its failed tests, the end of its log and the log's path.

REPORT_DIRECTORY :: "build/test-output"
REPORT_FRAME :: 100 * time.Millisecond
REPORT_SLOW :: 2 * time.Second
REPORT_HEARTBEAT :: 30 * time.Second
// Lines of a failed step's log printed after it.
REPORT_TAIL_LINES :: 40
// Slow tests listed in the live view; the rest are counted.
REPORT_SLOW_SHOWN :: 6
REPORT_SPINNER :: [?]string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
// Odin's test runner logs "Test #<n> <package>.<name> changed state to <state>.".
ODIN_STATE_MARK :: " changed state to "

Report_Test :: struct {
	name:    string,
	started: time.Tick,
}

Report_Step :: struct {
	section, name: string,
	log:           string, // its log file, under REPORT_DIRECTORY
	started:       time.Tick,
	phase:         string, // what it is doing now
	read:          i64, // bytes of the log already parsed
	partial:       string, // the log's unfinished last line
	running:       [dynamic]Report_Test,
	done, total:   int, // tests finished, and expected (0: unknown)
	failures:      [dynamic]string, // failed tests
	error:         string, // why it stopped, when the runner knows
}

Reporter :: struct {
	active:          bool, // check, test, fuzz or one of check's steps is running
	live:            bool, // stdout is a terminal: redraw in place
	in_step:         bool,
	step:            Report_Step,
	section:         string, // the last section heading printed
	drawn:           int, // lines of the live view on screen
	frame, beat:     time.Tick, // the last redraw, the last heartbeat
	spin:            int,
	started:         time.Tick,
	passed:          int,
	failed:          [dynamic]string,
	scratch:         virtual.Arena, // one frame's text
}

reporter: Reporter

// Where a test or a runner test reads what say and fail wrote, instead of the
// terminal. Unit tests of this package leave it nil, and their messages are dropped.
@(thread_local)
report_capture: ^strings.Builder

// Starts reporting: clears REPORT_DIRECTORY and chooses live or plain output.
report_open :: proc() {
	if reporter.active {
		return
	}
	term, _ := os.lookup_env("TERM", context.allocator)
	reporter.active = true
	reporter.live = terminal.is_terminal(os.stdout) && term != "dumb"
	reporter.started = time.tick_now()
	directory := fmt.aprintf("%s/%s", root_directory(), REPORT_DIRECTORY)
	os.remove_all(directory)
	directory_ensure(directory)
	_ = virtual.arena_init_growing(&reporter.scratch)
}

// Ends reporting with the run's summary and returns code.
report_close :: proc(code: int) -> int {
	if !reporter.active {
		return code
	}
	report_clear()
	elapsed := duration_text(time.tick_since(reporter.started))
	if len(reporter.failed) > 0 {
		names := strings.join(reporter.failed[:], ", ")
		report_print(fmt.tprintf("✗ %d failed: %s (%s)", len(reporter.failed), names, elapsed), .Red)
	} else if code != 0 {
		report_print(fmt.tprintf("✗ failed (%s)", elapsed), .Red)
	} else if reporter.passed > 1 {
		report_print(fmt.tprintf("✓ %d steps passed (%s)", reporter.passed, elapsed), .Green)
	}
	reporter.active = false
	return code
}

// The section of check a command's step belongs to, "" for a command check does not run.
command_section :: proc(name: string) -> string {
	switch name {
	case "tidy", "deps", "odin", "build", "layout":
		return "setup"
	case "signatures", "consumer", "credentials", "loopback", "native-errors", "ses-http2":
		return "e2e"
	}
	return ""
}

// The section of a test suite: the directory below tests/ ("unit", "integration", ...).
suite_section :: proc(relative: string) -> string {
	parts := strings.split(relative, "/", context.temp_allocator)
	return strings.clone(parts[1]) if len(parts) > 1 else "tests"
}

// Runs a command as one step of the report when it belongs to a section.
step_run :: proc(command: Command, arguments: []string) -> int {
	section := command_section(command.name)
	if section == "" || !reporter.active {
		return command.run(arguments)
	}
	report_step_begin(section, command.name)
	return report_step_end(command.run(arguments))
}

report_step_begin :: proc(section, name: string, total := 0) {
	if !reporter.active {
		return
	}
	if section != reporter.section {
		report_clear()
		report_print(section, .Bold)
		reporter.section = section
	}
	file := strings.concatenate({section, "-", name, ".log"})
	file, _ = strings.replace_all(file, "/", "-")
	reporter.step = {
		section = section,
		name    = name,
		log     = fmt.aprintf("%s/%s/%s", root_directory(), REPORT_DIRECTORY, file),
		started = time.tick_now(),
		total   = total,
	}
	reporter.in_step = true
	reporter.beat = time.tick_now()
	report_draw()
}

// Ends the step with its exit code: prints its line and, when it failed, why.
report_step_end :: proc(code: int) -> int {
	if !reporter.active || !reporter.in_step {
		return code
	}
	step := &reporter.step
	report_read(step)
	report_clear()
	reporter.in_step = false
	elapsed := duration_text(time.tick_since(step.started))
	if code == 0 {
		reporter.passed += 1
		counted := ""
		if step.done > 0 {
			counted = fmt.tprintf("  %d test%s", step.done, "" if step.done == 1 else "s")
		}
		report_print(fmt.tprintf("  ✓ %s%s  %s", step.name, counted, elapsed), .Green)
		return code
	}
	append(&reporter.failed, step.name)
	reason := step.error if step.error != "" else fmt.tprintf("exit %d", code)
	report_print(fmt.tprintf("  ✗ %s  %s  %s", step.name, elapsed, reason), .Red)
	for name in step.failures {
		report_print(fmt.tprintf("      failed: %s", name), .Red)
	}
	for line in report_tail(step.log, REPORT_TAIL_LINES) {
		report_print(fmt.tprintf("    │ %s", line), .None)
	}
	report_print(fmt.tprintf("    log: %s", relative_path(step.log)), .Dim)
	return code
}

// Called while a child runs: reads its log and redraws, at most once per frame.
report_tick :: proc() {
	if !reporter.active || !reporter.in_step || time.tick_since(reporter.frame) < REPORT_FRAME {
		return
	}
	// One frame's text lives in its own arena, so a redraw never frees what a caller
	// of wait still holds in context.temp_allocator.
	context.temp_allocator = virtual.arena_allocator(&reporter.scratch)
	defer virtual.arena_free_all(&reporter.scratch)
	report_read(&reporter.step)
	report_draw()
}

// Says what the step is doing now; shown as its detail.
report_phase :: proc(text: string) {
	if reporter.active && reporter.in_step {
		reporter.step.phase = strings.clone(text)
		report_tick()
	}
}

// An informational message: in the step's log (and its detail) while a step runs,
// on stdout otherwise.
say :: proc(format: string, arguments: ..any) {
	message_write(fmt.tprintf(format, ..arguments), false)
}

// A message the user must see even while a step runs: printed above the live view.
note :: proc(format: string, arguments: ..any) {
	text := fmt.tprintf(format, ..arguments)
	if report_capture != nil || !reporter.active {
		message_write(text, false)
		return
	}
	report_clear()
	report_print(text, .None)
	if reporter.in_step {
		report_log_append(reporter.step.log, text)
	}
	report_draw()
}

// Prints "tasks: <message>" as an error, keeps it as the running step's reason, and returns 1.
fail :: proc(format: string, arguments: ..any) -> int {
	text := fmt.tprintf(format, ..arguments)
	if reporter.active && reporter.in_step && reporter.step.error == "" && report_capture == nil {
		reporter.step.error = strings.clone(text)
	}
	message_write(fmt.tprintf("tasks: %s", text), true)
	return 1
}

// An error line without the "tasks:" prefix, such as one of several problems.
complain :: proc(format: string, arguments: ..any) {
	message_write(fmt.tprintf(format, ..arguments), true)
}

message_write :: proc(text: string, error: bool) {
	if report_capture != nil {
		strings.write_string(report_capture, text)
		strings.write_byte(report_capture, '\n')
		return
	}
	if reporter.active && reporter.in_step {
		report_log_append(reporter.step.log, text)
		if !error {
			reporter.step.phase = strings.clone(text)
		}
		return
	}
	if reporter.active {
		// Between steps, information goes to the run's own log; errors still print.
		report_log_append(fmt.tprintf("%s/%s/run.log", root_directory(), REPORT_DIRECTORY), text)
		if !error {
			return
		}
		report_clear()
	}
	when ODIN_TEST {
		return
	}
	fmt.fprintln(os.stderr if error else os.stdout, text)
}

// The file a child's output goes to while a step runs, "" otherwise.
report_log :: proc() -> string {
	return reporter.step.log if reporter.active && reporter.in_step else ""
}

// Explains a child that outlived its deadline: what it was and what was still running.
report_timeout :: proc(what: string, timeout: time.Duration) {
	text := fmt.tprintf("%s did not finish in %v", what, timeout)
	if reporter.active && reporter.in_step {
		report_read(&reporter.step)
		stuck := running_text(reporter.step.running[:], time.tick_now())
		if stuck != "" {
			text = fmt.tprintf("%s; still running: %s", text, stuck)
		}
	}
	fail("%s", text)
}

report_log_append :: proc(path, text: string) {
	file, error := os.open(path, {.Write, .Create, .Append}, os.Permissions_Default_File)
	if error != nil {
		return
	}
	defer os.close(file)
	os.write_string(file, text)
	os.write_string(file, "\n")
}

// Parses what the step's log gained since the last read.
report_read :: proc(step: ^Report_Step) {
	file, error := os.open(step.log)
	if error != nil {
		return
	}
	defer os.close(file)
	size, _ := os.file_size(file)
	if size <= step.read {
		return
	}
	buffer := make([]u8, size - step.read, context.temp_allocator)
	count, _ := os.read_at(file, buffer, step.read)
	step.read += i64(count)
	text := strings.concatenate({step.partial, string(buffer[:count])}, context.temp_allocator)
	for {
		end := strings.index_byte(text, '\n')
		if end < 0 {
			break
		}
		report_line(step, text[:end], time.tick_now())
		text = text[end + 1:]
	}
	step.partial = strings.clone(text)
}

// Updates the step from one line of its log.
report_line :: proc(step: ^Report_Step, line: string, now: time.Tick) {
	if name, state, ok := odin_state(line); ok {
		switch state {
		case "Running":
			append(&step.running, Report_Test{name = strings.clone(name), started = now})
		case "Successful", "Failed":
			step.done += 1
			if state == "Failed" {
				append(&step.failures, strings.clone(name))
			}
			for test, index in step.running {
				if test.name == name {
					ordered_remove(&step.running, index)
					break
				}
			}
		}
		return
	}
	if strings.has_prefix(line, "progress: ") {
		step.phase = strings.clone(line[len("progress: "):])
	}
}

// The test and its new state from Odin's state-change log line.
odin_state :: proc(line: string) -> (name, state: string, ok: bool) {
	mark := strings.index(line, ODIN_STATE_MARK)
	hash := strings.index(line, "] Test #")
	if mark < 0 || hash < 0 || hash > mark {
		return "", "", false
	}
	number := line[hash + len("] Test #"):mark]
	space := strings.index_byte(number, ' ')
	if space < 0 {
		return "", "", false
	}
	return number[space + 1:], strings.trim_right(line[mark + len(ODIN_STATE_MARK):], "."), true
}

// "aws.a (12s), aws.b (3.1s)" for the running tests, longest first.
running_text :: proc(running: []Report_Test, now: time.Tick) -> string {
	parts := make([dynamic]string, context.temp_allocator)
	for index := len(running) - 1; index >= 0; index -= 1 {
		test := running[index]
		append(&parts, fmt.tprintf("%s (%s)", test.name, duration_text(time.tick_diff(test.started, now))))
	}
	// Running holds tests in start order, so the oldest is first.
	for left, right := 0, len(parts) - 1; left < right; left, right = left + 1, right - 1 {
		parts[left], parts[right] = parts[right], parts[left]
	}
	return strings.join(parts[:], ", ", context.temp_allocator)
}

// "850ms", "4.2s", "3m05s".
duration_text :: proc(duration: time.Duration) -> string {
	if duration < time.Second {
		return fmt.tprintf("%dms", i64(duration / time.Millisecond))
	}
	if duration < time.Minute {
		return fmt.tprintf("%.1fs", time.duration_seconds(duration))
	}
	seconds := int(duration / time.Second)
	return fmt.tprintf("%dm%02ds", seconds / 60, seconds % 60)
}

// The lines of the step's live view.
step_lines :: proc(step: ^Report_Step, now: time.Tick, spinner: string) -> []string {
	lines := make([dynamic]string, context.temp_allocator)
	count := ""
	if step.total > 0 {
		count = fmt.tprintf("  %d/%d", step.done, step.total)
	} else if step.done > 0 {
		count = fmt.tprintf("  %d done", step.done)
	}
	elapsed := duration_text(time.tick_diff(step.started, now))
	phase := step.phase
	if step.total > 0 && step.done == 0 && len(step.running) == 0 {
		// A suite that started no test yet is still being compiled.
		phase = fmt.tprintf("compiling (%s)", phase) if phase != "" else "compiling"
	}
	detail := fmt.tprintf("  · %s", phase) if phase != "" else ""
	append(&lines, fmt.tprintf("  %s %s%s  %s%s", spinner, step.name, count, elapsed, detail))
	shown := 0
	for test in step.running {
		age := time.tick_diff(test.started, now)
		if age < REPORT_SLOW || shown == REPORT_SLOW_SHOWN {
			continue
		}
		shown += 1
		append(&lines, fmt.tprintf("      %s %s  %s", spinner, test.name, duration_text(age)))
	}
	if hidden := len(step.running) - shown; hidden > 0 && shown > 0 {
		append(&lines, fmt.tprintf("      + %d more running", hidden))
	}
	return lines[:]
}

report_draw :: proc() {
	if !reporter.active || !reporter.in_step {
		return
	}
	now := time.tick_now()
	reporter.frame = now
	spinners := REPORT_SPINNER
	reporter.spin = (reporter.spin + 1) % len(spinners)
	if !reporter.live {
		if time.tick_diff(reporter.beat, now) >= REPORT_HEARTBEAT {
			reporter.beat = now
			step := &reporter.step
			running := running_text(step.running[:], now)
			still := fmt.tprintf("; tests: %s", running) if running != "" else ""
			phase := fmt.tprintf(" (%s)", step.phase) if step.phase != "" else ""
			elapsed := duration_text(time.tick_diff(step.started, now))
			fmt.printf("  … %s still running after %s%s%s\n", step.name, elapsed, phase, still)
		}
		return
	}
	width, _, sized := terminal.get_terminal_size()
	if !sized || width < 20 {
		width = 100
	}
	report_clear()
	lines := step_lines(&reporter.step, now, spinners[reporter.spin])
	for line in lines {
		fmt.printf("\x1b[36m%s\x1b[0m\n", line_fit(line, width - 1))
	}
	reporter.drawn = len(lines)
}

// Erases the live view so permanent lines print above it.
report_clear :: proc() {
	if reporter.live && reporter.drawn > 0 {
		fmt.printf("\x1b[%dF\x1b[J", reporter.drawn)
	}
	reporter.drawn = 0
}

Report_Style :: enum {
	None,
	Bold,
	Dim,
	Green,
	Red,
}

report_print :: proc(text: string, style: Report_Style) {
	if !reporter.live {
		fmt.println(text)
		return
	}
	codes := [Report_Style]string {
		.None  = "",
		.Bold  = "\x1b[1m",
		.Dim   = "\x1b[2m",
		.Green = "\x1b[32m",
		.Red   = "\x1b[31m",
	}
	fmt.printf("%s%s\x1b[0m\n", codes[style], text)
}

// The line cut to width runes, so a redraw never wraps.
line_fit :: proc(line: string, width: int) -> string {
	count := 0
	for _, index in line {
		if count == width {
			return line[:index]
		}
		count += 1
	}
	return line
}

// Lines of Odin's test runner that say nothing about a failure.
ODIN_PREAMBLE :: [?]string {
	ODIN_STATE_MARK,
	"] Starting test runner with ",
	"] The random seed sent to every test is",
	"] Memory tracking is enabled.",
	"] < Final Mem/ Total Mem>",
}

// The last count lines of a log, without Odin's state changes and preamble.
report_tail :: proc(path: string, count: int) -> []string {
	kept := make([dynamic]string, context.temp_allocator)
	preamble := ODIN_PREAMBLE
	lines: for line in strings.split_lines(read_text(path), context.temp_allocator) {
		if strings.trim_space(line) == "" {
			continue
		}
		for mark in preamble {
			if strings.contains(line, mark) {
				continue lines
			}
		}
		append(&kept, line)
	}
	return kept[max(0, len(kept) - count):]
}

relative_path :: proc(path: string) -> string {
	root := fmt.tprintf("%s/", root_directory())
	return strings.trim_prefix(path, root)
}

// What a child is, for the step's detail: "odin test tests/unit", "openssl".
command_describe :: proc(command: []string) -> string {
	if len(command) == 0 {
		return ""
	}
	program := filepath.base(command[0])
	if program == "odin" && len(command) >= 3 {
		target := command[2]
		if index := strings.index(target, "/tests/"); index >= 0 {
			target = target[index + 1:]
		} else {
			target = filepath.base(target)
		}
		return fmt.tprintf("odin %s %s", command[1], target)
	}
	return program
}

package main

import "core:c"
import "core:crypto/hash"
import "core:encoding/hex"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"

// Base deadlines. AWS_TASK_TIMEOUT_SCALE, a positive integer, multiplies both.
BUILD_TIMEOUT :: 120 * time.Second
// How long a program the tasks build may run: the native-errors driver, the consumer.
RUN_TIMEOUT :: 120 * time.Second
TIMEOUT_SCALE_ENV :: "AWS_TASK_TIMEOUT_SCALE"

// The multiplier in AWS_TASK_TIMEOUT_SCALE. Empty is 1. ok is false when text is
// not a positive base-10 integer, or when base * scale would overflow.
timeout_scale_parse :: proc(text: string, base: time.Duration) -> (scale: int, ok: bool) {
	if text == "" {
		return 1, true
	}
	value, parsed := strconv.parse_int(text, 10)
	if !parsed || value < 1 {
		return 0, false
	}
	if base > 0 && time.Duration(value) > max(time.Duration) / base {
		return 0, false
	}
	return value, true
}

timeout_scale :: proc(base: time.Duration) -> (scale: int, ok: bool) {
	if value, found := os.lookup_env(TIMEOUT_SCALE_ENV, context.allocator); found {
		return timeout_scale_parse(value, base)
	}
	return 1, true
}

// Stops the process when AWS_TASK_TIMEOUT_SCALE is not a positive integer.
task_timeout :: proc(base: time.Duration) -> time.Duration {
	scale, ok := timeout_scale(base)
	if !ok {
		fail("%s must be a positive integer", TIMEOUT_SCALE_ENV)
		os.exit(1)
	}
	return base * time.Duration(scale)
}

compiler :: proc() -> string {
	if value, found := os.lookup_env("ODIN", context.allocator); found && value != "" {
		return value
	}
	return "odin"
}

// The compiler as an absolute path, for digests and for children started elsewhere.
compiler_path :: proc() -> string {
	name := compiler()
	if strings.contains_rune(name, '/') {
		absolute, _ := os.get_absolute_path(name, context.allocator)
		return absolute
	}
	search, _ := os.lookup_env("PATH", context.allocator)
	for directory in strings.split(search, ":") {
		candidate := fmt.aprintf("%s/%s", directory, name)
		if directory != "" && os.is_file(candidate) {
			return candidate
		}
	}
	return name
}

@(private = "file")
shared_pinned: string

// The collection the dependencies come from: WEBTOOLS_SHARED when it is set,
// otherwise the pinned collection, which is fetched when this lock is new.
shared_source :: proc() -> string {
	if value, found := os.lookup_env("WEBTOOLS_SHARED", context.allocator); found && value != "" {
		return value
	}
	if shared_pinned == "" {
		path, ok := pinned_collection(root_directory())
		if !ok {
			fail("cannot prepare the pinned dependencies; set WEBTOOLS_SHARED to a collection that has them")
			os.exit(1)
		}
		shared_pinned = path
	}
	return shared_pinned
}


// A private scratch directory with a resolved path. Remove it with os.remove_all.
work_directory :: proc(name: string) -> (path: string, ok: bool) {
	created, error := os.make_directory_temp("", fmt.aprintf("aws-%s-*", name), context.allocator)
	if error != nil {
		return "", false
	}
	resolved := posix.realpath(strings.clone_to_cstring(created))
	if resolved == nil {
		return "", false
	}
	return strings.clone(string(resolved)), true
}

root_directory :: proc() -> string {
	directory, _ := os.get_working_directory(context.allocator)
	return directory
}

// Vet only this repository's packages. The dependencies are vetted in their own
// repositories, and surf brings in the whole async root.
VET_PACKAGES :: "-vet-packages:aws,main"

// A collection with aws from this checkout and the pinned dependencies.
stage_collection :: proc(work: string) -> (shared: string, ok: bool) {
	shared = fmt.aprintf("%s/shared", work)
	if os.make_directory(shared) != nil ||
		os.symlink(fmt.aprintf("%s/src", root_directory()), fmt.aprintf("%s/aws", shared)) != nil {
		return "", false
	}
	source, _ := os.get_absolute_path(shared_source(), context.allocator)
	pins, parsed := pins_read(root_directory())
	if !parsed {
		fail("cannot read .krs/packages.json")
		return "", false
	}
	for pin in pins {
		path := fmt.aprintf("%s/%s", source, pin.name)
		if !os.is_directory(path) {
			fail("shared:%s is pinned but not in %s", pin.name, source)
			return "", false
		}
		if os.symlink(path, fmt.aprintf("%s/%s", shared, pin.name)) != nil {
			return "", false
		}
	}
	return shared, true
}

clang_major :: proc(version_text: string) -> string {
	marker :: "clang version "
	at := strings.index(version_text, marker)
	if at < 0 {
		return ""
	}
	digits := version_text[at + len(marker):]
	end := 0
	for end < len(digits) && digits[end] >= '0' && digits[end] <= '9' {
		end += 1
	}
	return digits[:end]
}

// Prefer an explicit linker, then a versioned clang, then a matching system clang.
sanitizer_clang_choose :: proc(
	explicit, backend_major, system_major: string,
	candidates: []string,
	exists: proc(path: string) -> bool,
) -> (path: string, ok: bool, message: string) {
	if explicit != "" {
		return explicit, true, ""
	}
	if backend_major == "" {
		return "", true, ""
	}
	for candidate in candidates {
		if exists(candidate) {
			return candidate, true, ""
		}
	}
	if system_major == backend_major {
		return "", true, ""
	}
	return "", false, fmt.aprintf("need clang %s: install llvm@%s or set ODIN_CLANG_PATH", backend_major, backend_major)
}

// Sanitized builds link the sanitizer runtime of the linking clang, which must match Odin's
// LLVM. Unless ODIN_CLANG_PATH is set, prefer a clang of that major version.
sanitizer_clang_select :: proc() -> (ok: bool) {
	explicit, _ := os.lookup_env("ODIN_CLANG_PATH", context.allocator)
	report, report_code := output({compiler(), "report"})
	marker :: "Backend: LLVM "
	major := ""
	if at := strings.index(report, marker); report_code == 0 && at >= 0 {
		major = report[at + len(marker):]
		if dot := strings.index_any(major, ".\n "); dot >= 0 {
			major = major[:dot]
		}
	}
	candidates := []string{
		fmt.aprintf("/opt/homebrew/opt/llvm@%s/bin/clang", major),
		fmt.aprintf("/usr/local/opt/llvm@%s/bin/clang", major),
		fmt.aprintf("/usr/lib/llvm-%s/bin/clang", major),
	}
	version, version_code := output({"clang", "--version"})
	system_major := clang_major(version) if version_code == 0 else ""
	path, chosen, message := sanitizer_clang_choose(explicit, major, system_major, candidates, os.is_file)
	if !chosen {
		fail("%s", message)
		return false
	}
	if path != "" {
		os.set_env("ODIN_CLANG_PATH", path)
	}
	return true
}

// One child process in its own session, so a deadline can end everything it
// started. Descriptors left at zero are inherited.
Spawn :: struct {
	command:     []string,
	directory:   string,
	// When exact is set the child receives only environment ("NAME=value").
	environment: []string,
	exact:       bool,
	output:      string, // file that receives stdout
	errors:      string, // file that receives stderr; "&output" shares stdout
}

Child :: struct {
	pid:    posix.pid_t,
	reaped: bool,
	status: c.int, // valid when reaped
}

spawn :: proc(options: Spawn) -> (child: Child, ok: bool) {
	arguments := make([]cstring, len(options.command) + 1)
	for argument, index in options.command {
		arguments[index] = strings.clone_to_cstring(argument)
	}
	variables := make([]cstring, len(options.environment) + 1)
	for variable, index in options.environment {
		variables[index] = strings.clone_to_cstring(variable)
	}
	directory := strings.clone_to_cstring(options.directory)
	null := posix.open("/dev/null", {.RDWR})
	stdout, stderr := posix.FD(-1), posix.FD(-1)
	if options.output != "" {
		stdout = posix.open(strings.clone_to_cstring(options.output), {.WRONLY, .CREAT, .TRUNC}, {.IRUSR, .IWUSR})
	} else if log := report_log(); log != "" {
		// While a step runs, a child's output without a file of its own goes to the
		// step's log, stderr included unless it has its own file.
		stdout = posix.open(strings.clone_to_cstring(log), {.WRONLY, .CREAT, .APPEND}, {.IRUSR, .IWUSR})
		if options.errors == "" {
			stderr = posix.dup(stdout)
		}
	}
	if options.errors != "" && options.errors != "&output" {
		stderr = posix.open(strings.clone_to_cstring(options.errors), {.WRONLY, .CREAT, .TRUNC}, {.IRUSR, .IWUSR})
	}
	pid := posix.fork()
	if pid == 0 {
		// Only system calls from here.
		posix.setsid()
		if options.directory != "" && posix.chdir(directory) != .OK {
			posix._exit(126)
		}
		posix.dup2(null, 0)
		if stdout >= 0 {
			posix.dup2(stdout, 1)
		}
		if options.errors == "&output" {
			posix.dup2(1, 2)
		} else if stderr >= 0 {
			posix.dup2(stderr, 2)
		}
		for descriptor in 3 ..< 1024 {
			posix.close(posix.FD(descriptor))
		}
		if options.exact {
			posix.execve(arguments[0], raw_data(arguments), raw_data(variables))
		} else {
			posix.execvp(arguments[0], raw_data(arguments))
		}
		posix._exit(127)
	}
	posix.close(null)
	if stdout >= 0 {
		posix.close(stdout)
	}
	if stderr >= 0 {
		posix.close(stderr)
	}
	if pid < 0 {
		return {}, false
	}
	return {pid = pid}, true
}

// The exit code of child, or finished == false after it outlived timeout and was
// killed with its whole session. A zero timeout waits without limit. While a step
// is reported it polls, so the live view keeps moving.
wait :: proc(child: ^Child, timeout: time.Duration = 0) -> (code: int, finished: bool) {
	started := time.tick_now()
	polling := timeout > 0 || reporter.active
	for !child.reaped {
		report_tick()
		result := posix.waitpid(child.pid, &child.status, {.NOHANG} if polling else {})
		if result == child.pid {
			child.reaped = true
			break
		}
		if result < 0 && posix.errno() != .EINTR {
			return -1, true
		}
		if timeout > 0 && time.tick_since(started) >= timeout {
			stop(child)
			return -1, false
		}
		time.sleep(5 * time.Millisecond)
	}
	if posix.WIFEXITED(child.status) {
		return int(posix.WEXITSTATUS(child.status)), true
	}
	return 128 + int(posix.WTERMSIG(child.status)), true
}

alive :: proc(child: ^Child) -> bool {
	for !child.reaped {
		result := posix.waitpid(child.pid, &child.status, {.NOHANG})
		if result < 0 && posix.errno() == .EINTR {
			continue
		}
		child.reaped = result == child.pid
		return result == 0
	}
	return false
}

// Ends the child and the session it started, and reaps it. The child is signalled
// first because it may not have called setsid yet.
stop :: proc(child: ^Child) {
	if child.reaped {
		return
	}
	posix.kill(child.pid, .SIGTERM)
	posix.killpg(child.pid, .SIGTERM)
	time.sleep(50 * time.Millisecond)
	posix.kill(child.pid, .SIGKILL)
	posix.killpg(child.pid, .SIGKILL)
	for {
		result := posix.waitpid(child.pid, &child.status, {})
		if result < 0 && posix.errno() == .EINTR {
			continue
		}
		child.reaped = result == child.pid
		break
	}
}

// Runs a command with this process's output and returns its exit code; 124 means
// it outlived timeout. what names it in the report; empty describes the command.
run :: proc(command: []string, directory := "", timeout: time.Duration = 0, what := "") -> int {
	what := what if what != "" else command_describe(command)
	report_phase(what)
	child, started := spawn({command = command, directory = directory})
	if !started {
		return fail("cannot start %s", command[0])
	}
	code, finished := wait(&child, timeout)
	if !finished {
		report_timeout(what, timeout)
		return 124
	}
	return code
}

// The standard output of a short command.
output :: proc(command: []string, directory := "") -> (text: string, code: int) {
	state, stdout, _, error := os.process_exec({command = command, working_dir = directory}, context.allocator)
	if error != nil {
		return "", 127
	}
	return string(stdout), state.exit_code
}

sha256_file :: proc(path: string) -> string {
	data, error := os.read_entire_file(path, context.allocator)
	if error != nil {
		return ""
	}
	digest: [32]u8
	hash.hash(.SHA256, data, digest[:])
	return string(hex.encode(digest[:]))
}

read_text :: proc(path: string) -> string {
	data, _ := os.read_entire_file(path, context.allocator)
	return string(data)
}

// Creates a directory and its parents; an existing directory is fine.
directory_ensure :: proc(path: string) -> bool {
	os.make_directory_all(path)
	return os.is_directory(path)
}

// Copies the non-hidden files of a directory tree.
copy_tree :: proc(source, target: string, hidden := false) -> bool {
	directory_ensure(target) or_return
	entries, error := os.read_all_directory_by_path(source, context.allocator)
	if error != nil {
		return false
	}
	for entry in entries {
		// .git is never copied; other hidden entries only when asked for.
		if entry.name == ".git" || !hidden && strings.has_prefix(entry.name, ".") {
			continue
		}
		destination := fmt.aprintf("%s/%s", target, entry.name)
		if os.is_directory(entry.fullpath) {
			copy_tree(entry.fullpath, destination, hidden) or_return
		} else if os.copy_file(destination, entry.fullpath) != nil {
			return false
		}
	}
	return true
}

// Splits "--name value" options from the rest. Unknown options are an error.
option_value :: proc(arguments: []string, index: ^int) -> (value: string, ok: bool) {
	if index^ + 1 >= len(arguments) {
		return "", false
	}
	index^ += 1
	return arguments[index^], true
}

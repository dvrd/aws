// The project's task runner. Taskfile.yml builds it to build/tasks and every task
// is one of its commands, run from the repository root.
//
// ODIN selects the compiler (default "odin"). The dependencies come from the pins
// of .krs/packages.json, fetched once per lock into build/shared;
// WEBTOOLS_SHARED selects another collection instead.
package main

import "core:fmt"
import "core:mem/virtual"
import "core:os"

Command :: struct {
	name:        string,
	run:         proc(arguments: []string) -> int,
	usage:       string,
	description: string,
}

COMMANDS := [?]Command {
	{"deps", deps_command, "deps [--strict]", "Compare the shared collection with the pins in .krs/packages.json."},
	{
		"deps:install",
		deps_install_command,
		"deps:install",
		"Fetch the packages pinned in .krs/packages.json into build/shared.",
	},
	{"odin", odin_command, "odin [--strict]", "Compare the compiler with the Odin fork commit in ODIN_COMMIT."},
	{"check", check_command, "check", "Type-check the library and run every offline test."},
	{"tidy", tidy_command, "tidy", "Check procedure length, line length and banned patterns."},
	{"build", build_command, "build [Odin flags]", "Type-check the library with vet and warnings as errors."},
	{
		"test",
		test_command,
		"test [--shared DIR] [--package DIR] [-- Odin flags]",
		"Stage the checkout and run the Odin test suites.",
	},
	{
		"fuzz",
		fuzz_command,
		"fuzz [--seed N] [--rounds M]",
		"Run the fuzz suite. With no seed, one is taken from the clock and printed.",
	},
	{"layout", layout_command, "layout", "Check that every source file has a unit test file of the same name."},
	{
		"signatures",
		signatures_command,
		"signatures",
		"Check the SigV4 reference signatures by recomputing them with OpenSSL.",
	},
	{"consumer", consumer_command, "consumer", "Build and run a consumer that vendors the library."},
	{
		"credentials",
		credentials_command,
		"credentials [--only FIXTURE]",
		"Run the credential resolver fixtures under the address sanitizer.",
	},
	{
		"loopback",
		loopback_command,
		"loopback [--mode default|observer] [--report FILE]",
		"Observe the native S3 GET against an owned TLS loopback peer.",
	},
	{
		"native-errors",
		native_errors_command,
		"native-errors [--report FILE]",
		"Check S3 error handling against an owned TLS peer.",
	},
	{"probe", probe_command, "probe", "Build the live qualification probe into build/probe."},
	{
		"version",
		version_command,
		"version [--stable]",
		"Show the last released version and the one the next release would get.",
	},
	{
		"release",
		release_command,
		"release [--stable] [--allow-drift] [--push]",
		"Check, then tag HEAD with the next semantic version. --stable publishes v1.0.0.",
	},
}

main :: proc() {
	arena: virtual.Arena
	if virtual.arena_init_growing(&arena) != nil {
		os.exit(70)
	}
	context.allocator = virtual.arena_allocator(&arena)
	if len(os.args) < 2 || os.args[1] == "--help" || os.args[1] == "-h" {
		fmt.println("usage: tasks <command> [options]")
		for command in COMMANDS {
			fmt.printf("  %-14s %s\n", command.name, command.description)
		}
		os.exit(0 if len(os.args) >= 2 else 64)
	}
	name := os.args[1]
	arguments := os.args[2:]
	for command in COMMANDS {
		if name != command.name {
			continue
		}
		if len(arguments) == 1 && (arguments[0] == "--help" || arguments[0] == "-h") {
			fmt.printf("usage: tasks %s\n\n%s\n", command.usage, command.description)
			return
		}
		os.exit(command.run(arguments))
	}
	fmt.eprintf("tasks: unknown command %q (see tasks --help)\n", name)
	os.exit(64)
}

// Everything offline, in the order a failure is cheapest to find. Each step is a
// command of COMMANDS.
CHECK_STEPS :: []string {
	"tidy",
	"deps",
	"odin",
	"build",
	"test",
	"signatures",
	"consumer",
	"credentials",
	"loopback",
	"native-errors",
}

check_command :: proc(arguments: []string) -> int {
	for step in CHECK_STEPS {
		command, found := command_find(step)
		if !found {
			return fail("check has no step %s", step)
		}
		if code := command.run(nil); code != 0 {
			fmt.eprintf("tasks: %s failed\n", step)
			return code
		}
	}
	return 0
}

command_find :: proc(name: string) -> (Command, bool) {
	for command in COMMANDS {
		if command.name == name {
			return command, true
		}
	}
	return {}, false
}

build_command :: proc(arguments: []string) -> int {
	command := make([dynamic]string)
	append(&command, compiler(), "check", "src", "-no-entry-point", "-vet", VET_PACKAGES, "-warnings-as-errors")
	append(&command, fmt.aprintf("-collection:shared=%s", shared_source()))
	append(&command, ..arguments)
	return run(command[:], timeout = task_timeout(BUILD_TIMEOUT))
}

package main

import "core:fmt"
import "core:os"

SES_HTTP2_PROGRAM :: "tests/e2e/ses_http2"

// Builds the SES HTTP/2 program (tests/e2e/ses_http2) and runs its cases: ses_send
// with the default executor against an owned TLS server that speaks HTTP/2 only.
ses_http2_command :: proc(arguments: []string) -> int {
	if len(arguments) > 0 {
		return fail("unknown option: %s", arguments[0])
	}
	work, created := work_directory("ses-http2")
	if !created {
		return fail("cannot create a work directory")
	}
	defer os.remove_all(work)
	shared, staged := stage_collection(work)
	if !staged {
		return fail("cannot stage the shared collection")
	}
	if !sanitizer_clang_select() {
		return 1
	}
	program := fmt.aprintf("%s/ses-http2", work)
	command := make([dynamic]string)
	append(&command, compiler(), "build", SES_HTTP2_PROGRAM)
	append(&command, fmt.aprintf("-collection:shared=%s", shared), fmt.aprintf("-out:%s", program))
	append(&command, ..SANITIZED_FLAGS)
	if code := run(command[:], timeout = task_timeout(BUILD_TIMEOUT)); code != 0 {
		return code
	}
	return run({program}, timeout = task_timeout(RUN_TIMEOUT))
}

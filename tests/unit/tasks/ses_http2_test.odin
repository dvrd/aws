package main

import "core:fmt"
import "core:os"
import "core:testing"

@(test)
the_ses_http2_program_is_where_the_task_builds_it :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	testing.expect(t, os.is_file(fmt.aprintf("%s/main.odin", SES_HTTP2_PROGRAM)))
	// It serves the native-errors fixture certificate.
	for certificate in ([]string{"localhost.pem", "rsa2048.pem"}) {
		testing.expectf(t, os.is_file(fmt.aprintf("tests/e2e/native_errors/tls/%s", certificate)), "%s", certificate)
	}
}

@(test)
ses_http2_takes_no_options :: proc(t: ^testing.T) {
	testing.expect_value(t, ses_http2_command({"--report"}), 1)
}

@(test)
check_sends_ses_over_http2 :: proc(t: ^testing.T) {
	found := false
	for step in CHECK_STEPS {
		found ||= step == "ses-http2"
	}
	testing.expect(t, found)
}

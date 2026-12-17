package aws

import network_client "shared:surf"
import "core:mem"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import "shared:async"

@(test)
ses_operation_uses_injected_http_and_preserves_outcomes :: proc(t: ^testing.T) {
	sync.mutex_lock(&aws_test_http_mutex)
	defer sync.mutex_unlock(&aws_test_http_mutex)
	credentials := AWS_Credentials{"fixture-key", "fixture-secret", ""}
	config := SES_Config {
		region    = "us-east-1",
		sender    = "from@example.test",
		recipient = "to@example.test",
	}

	state := AWS_Test_HTTP {
		t        = t,
		method   = .POST,
		url      = "https://email.us-east-1.amazonaws.com/v2/email/outbound-emails",
		body     = `{"FromEmailAddress":"from@example.test","Destination":{"ToAddresses":["to@example.test"]},"Content":{"Simple":{"Subject":{"Data":"subject","Charset":"UTF-8"},"Body":{"Text":{"Data":"body","Charset":"UTF-8"}}}}}`,
		status   = .OK,
		response = `{"MessageId":"fixture-message"}`,
		ok       = true,
	}

	aws_test_http_state = &state
	defer {
		aws_test_http_state = nil
	}

	testing.expect_value(t, ses_send(config, credentials, "subject", "body", time.Time{}, aws_test_http), .None)
	state.response = "{}"
	testing.expect_value(
		t,
		ses_send(config, credentials, "subject", "body", time.Time{}, aws_test_http),
		.Invalid_Response,
	)
	state.status = .Forbidden
	testing.expect_value(t, ses_send(config, credentials, "subject", "body", time.Time{}, aws_test_http), .Rejected)
	state.status = .None
	state.ok = false
	testing.expect_value(t, ses_send(config, credentials, "subject", "body", time.Time{}, aws_test_http), .Unavailable)
	// SES answered 200 but the body was lost: the message was accepted, so this
	// must never be reported as Unavailable (which invites a resend).
	state.status = .OK
	state.ok = false
	testing.expect_value(
		t,
		ses_send(config, credentials, "subject", "body", time.Time{}, aws_test_http),
		.Invalid_Response,
	)
	testing.expect_value(t, state.calls, 5)

	ses_validation = {}
	defer {
		delete(ses_validation.token)
		ses_validation.token = ""
	}
	tokened := AWS_Credentials{"fixture-key", "fixture-secret", "fixture-token"}
	testing.expect_value(t, ses_send(config, tokened, "subject", "body", time.Time{}, ses_validation_http), .None)
	testing.expect_value(t, ses_validation.calls, 1)
	testing.expect_value(t, ses_validation.token, "fixture-token")
}

SES_Validation :: struct {
	calls: int,
	token: string,
}

// Written only by tests that hold aws_test_http_mutex.
ses_validation: SES_Validation

ses_validation_http :: proc(request: HTTP_Request) -> ([]u8, HTTP_Result) {
	ses_validation.calls += 1
	for header in request.headers {
		if header.name == "x-amz-security-token" {
			delete(ses_validation.token)
			ses_validation.token = strings.clone(header.value, context.allocator)
		}
	}
	return transmute([]u8)string(`{"MessageId":"m"}`), {status = .OK, ok = true, transport_ok = true}
}

@(test)
ses_config_and_message_are_checked_before_sending :: proc(t: ^testing.T) {
	sync.mutex_lock(&aws_test_http_mutex)
	defer sync.mutex_unlock(&aws_test_http_mutex)
	context.allocator = context.temp_allocator
	credentials := AWS_Credentials{"fixture-key", "fixture-secret", ""}
	good := SES_Config {
		region    = "us-east-1",
		sender    = "from@example.test",
		recipient = "to@example.test",
	}
	ses_validation = {}

	configs := [?]SES_Config {
		{region = "", sender = good.sender, recipient = good.recipient},
		{region = strings.repeat("a", 33), sender = good.sender, recipient = good.recipient},
		{region = "us.east.1", sender = good.sender, recipient = good.recipient},
		{region = good.region, sender = "a@", recipient = good.recipient},
		{region = good.region, sender = "fromexample.test", recipient = good.recipient},
		{region = good.region, sender = good.sender, recipient = "to @example.test"},
		{region = good.region, sender = "<from@example.test", recipient = good.recipient},
	}
	for config, index in configs {
		testing.expect_value(
			t,
			ses_send(config, credentials, "subject", "body", time.Time{}, ses_validation_http),
			SES_Error.Invalid_Config,
		)
		testing.expectf(t, ses_validation.calls == 0, "config %d", index)
	}
	testing.expect_value(t, ses_send(good, credentials, "subject", "body", time.Time{}, nil), SES_Error.Invalid_Config)
	testing.expect_value(
		t,
		ses_send(good, {}, "subject", "body", time.Time{}, ses_validation_http),
		SES_Error.Invalid_Config,
	)
	testing.expect_value(t, ses_validation.calls, 0)

	long_subject := strings.repeat("s", 201)
	long_text := strings.repeat("t", 8193)
	for item in ([]struct {
			subject, text: string,
		} {
			{"", "body"},
			{long_subject, "body"},
			{"sub\rject", "body"},
			{"subject", ""},
			{"subject", long_text},
		}) {
		testing.expect_value(
			t,
			ses_send(good, credentials, item.subject, item.text, time.Time{}, ses_validation_http),
			SES_Error.Invalid_Message,
		)
	}
	testing.expect_value(t, ses_validation.calls, 0)

	testing.expect_value(
		t,
		ses_send(
			good,
			credentials,
			strings.repeat("s", 200),
			strings.repeat("t", 8192),
			time.Time{},
			ses_validation_http,
		),
		SES_Error.None,
	)
	testing.expect_value(t, ses_validation.calls, 1)
}

@(test)
ses_keeps_the_same_shared_sigv4_owner_with_its_service_scope :: proc(t: ^testing.T) {
	credentials := AWS_Credentials{"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", ""}
	headers := ses_headers(
		"us-east-1",
		credentials,
		"email.us-east-1.amazonaws.com",
		"20130524T000000Z",
		transmute([]u8)string(`{"fixture":true}`),
	)
	testing.expect_value(t, len(headers), 3)
	testing.expect_value(t, headers[2].name, "Authorization")
	testing.expect_value(
		t,
		headers[2].value,
		"AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/ses/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=e99a4c5a7187beeb1818b101c484bbee3869e6b24eac0d093e2111c1a4ce0153",
	)
}

SES_Hardening :: struct {
	status: async.HTTP_Status,
	date:   string,
}

ses_hardening: SES_Hardening

ses_hardening_mutex: sync.Mutex

ses_hardening_http :: proc(request: HTTP_Request) -> ([]u8, HTTP_Result) {
	for header in request.headers {
		if header.name == "x-amz-date" {
			delete(ses_hardening.date)
			ses_hardening.date = strings.clone(header.value, context.allocator)
		}
	}
	return transmute([]u8)string(`{"MessageId":"fixture-message"}`), {status = ses_hardening.status, ok = ses_hardening.status == .OK, transport_ok = true}
}

@(test)
ses_signs_with_the_current_time_and_treats_every_answer_as_acknowledged :: proc(t: ^testing.T) {
	sync.mutex_lock(&ses_hardening_mutex)
	defer sync.mutex_unlock(&ses_hardening_mutex)
	credentials := AWS_Credentials{"fixture-key", "fixture-secret", ""}
	config := SES_Config {
		region    = "us-east-1",
		sender    = "from@example.test",
		recipient = "to@example.test",
	}
	before, before_ok := s3_timestamp(time.now())
	testing.expect(t, before_ok)
	delete(ses_hardening.date)
	ses_hardening = {
		status = .OK,
	}
	defer {
		delete(ses_hardening.date)
		ses_hardening.date = ""
	}
	testing.expect_value(
		t,
		ses_send(config, credentials, "subject", "body", time.Time{}, ses_hardening_http),
		SES_Error.None,
	)
	after, after_ok := s3_timestamp(time.now())
	testing.expect(t, after_ok)
	testing.expect(t, ses_hardening.date >= before && ses_hardening.date <= after, "the zero time signs with the current time")

	fixed := time.unix(1369353600, 0)
	testing.expect_value(t, ses_send(config, credentials, "subject", "body", fixed, ses_hardening_http), SES_Error.None)
	testing.expect_value(t, ses_hardening.date, "20130524T000000Z")

	for item in ([]struct {
			status:   int,
			expected: SES_Error,
		} {
			{400, .Rejected},
			{403, .Rejected},
			{404, .Rejected},
			{301, .Rejected},
			// A throttle or a server error is still an acknowledged answer.
			{429, .Rejected},
			{503, .Rejected},
		}) {
		ses_hardening.status = async.HTTP_Status(item.status)
		testing.expect_value(t, ses_send(config, credentials, "subject", "body", fixed, ses_hardening_http), item.expected)
	}
}

ses_stamp_fail_allocate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]byte,
	mem.Allocator_Error,
) {
	_, _, _, _, _, _ = data, size, alignment, old_memory, old_size, loc
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		return nil, .Out_Of_Memory
	}
	return nil, nil
}

@(test)
s3_timestamp_reports_a_failed_copy :: proc(t: ^testing.T) {
	saved := context.temp_allocator
	context.temp_allocator = {procedure = ses_stamp_fail_allocate}
	stamp, ok := s3_timestamp(time.unix(1369353600, 0))
	context.temp_allocator = saved
	testing.expect_value(t, ok, false)
	testing.expect_value(t, stamp, "")
}

@(test)
ses_headers_refuse_a_short_stamp :: proc(t: ^testing.T) {
	headers := ses_headers(
		"us-east-1",
		{"fixture-key", "fixture-secret", ""},
		"email.us-east-1.amazonaws.com",
		"",
		[]u8{'{', '}'},
	)
	testing.expect(t, headers == nil)
}

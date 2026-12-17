package main

import aws "shared:aws"
import "core:encoding/json"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:time"
import "shared:async"
import "shared:surf"

Reason :: enum {
	None,
	Opt_In_Required,
	Invalid_Scope,
	Transport_Failed,
	Unexpected_Response,
}
Result :: struct {
	schema:                             int,
	http_denied:                        bool,
	reason:                             Reason,
	http_status, native_executor_calls: int,
	s3_kind:                            aws.S3_Error,
}
Capture :: struct {
	status: async.HTTP_Status,
	calls:  int,
}

hex_id :: proc(value: string) -> bool {
	if len(value) != 32 {
		return false
	}

	for c in value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}

	return true
}
scope_valid :: proc(bucket, region, key: string) -> bool {
	if !strings.has_prefix(bucket, "webtools-qualification-") ||
	   aws.s3_config_check({bucket = bucket, region = region}) != .None ||
	   len(region) > 32 ||
	   len(region) == 0 {
		return false
	}

	for c in region {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}

	parts := strings.split(key, "/")
	defer delete(parts)
	if len(parts) != 3 ||
	   parts[0] != "qualification" ||
	   !hex_id(parts[1]) ||
	   len(parts[2]) != 36 ||
	   !strings.has_suffix(parts[2], ".txt") {
		return false
	}

	return hex_id(parts[2][:32])
}

// Records only the status and a count, then delegates to the default executor: verified TLS,
// no redirects, no replay. The wait is at most 10 s. No XML is kept.
capture_get :: proc(request: aws.HTTP_Request) -> ([]u8, aws.HTTP_Result) {
	capture := cast(^Capture)context.user_ptr
	assert(capture != nil)
	if capture.calls != 0 {
		return nil, {error = surf.http_failure(async.HTTP_Error.Invalid_Config, .Configuration, .Not_Sent)}
	}
	capture.calls += 1
	forward := request
	forward.timeout_ms = min(request.timeout_ms, 10000)
	body, result := aws.http_execute_default(forward)
	capture.status = result.status
	return body, result
}
result_of :: proc(capture: Capture, error: aws.S3_Error) -> Result {
	result := Result {
		schema                = 1,
		http_status           = int(capture.status),
		native_executor_calls = capture.calls,
		s3_kind               = error,
	}

	if capture.status == .Forbidden && capture.calls == 1 && error == .Rejected {
		result.http_denied = true
	} else {
		result.reason = .Transport_Failed if capture.status == .None else .Unexpected_Response
	}

	return result
}
run :: proc(args: []string) -> Result {
	if len(args) != 8 || args[1] != "--bucket" || args[3] != "--region" || args[5] != "--key" || args[7] != "--live" {
		return {schema = 1, reason = .Opt_In_Required}
	}

	if !scope_valid(args[2], args[4], args[6]) {
		return {schema = 1, reason = .Invalid_Scope}
	}

	capture: Capture
	previous := context.user_ptr
	context.user_ptr = &capture
	defer context.user_ptr = previous
	// Public synthetic values only. Ambient environment/profile keys are never read.
	body, error := aws.s3_get(
		{bucket = args[2], region = args[4]},
		{access_key = "invalid-synthetic-access", secret_key = "public-fixture-not-a-secret"},
		args[6],
		1024,
		time.now(),
		http_execute = capture_get,
	)
	defer delete(body)

	return result_of(capture, error)
}
main :: proc() {
	result := run(os.args)
	data, error := json.marshal(result, {use_enum_names = true})

	if error != nil {
		os.exit(2)
	}

	fmt.println(string(data))
	delete(data)

	if !result.http_denied {
		os.exit(2)
	}
}

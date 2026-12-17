package main

import "core:net"
import "core:fmt"
import "core:mem"
import "core:os"
import aws "shared:aws"
import surf "shared:surf"

mode: string
calls: int
metadata :: proc(request: aws.HTTP_Request) -> ([]u8, aws.HTTP_Result) {
	assert(
		request.allow_http &&
		request.timeout_ms == 1500 &&
		request.ca_file == "" &&
		len(request.body) == 0 &&
		request.upload_file == nil &&
		request.upload_size == 0,
	)
	step := calls
	calls += 1
	if mode == "imds" {
		switch step {
		case 0:
			assert(request.method == .PUT && request.url == "http://169.254.169.254/latest/api/token")
			assert(
				len(request.headers) == 1 &&
				request.headers[0].name == "X-aws-ec2-metadata-token-ttl-seconds" &&
				request.headers[0].value == "60",
			)
			return transmute([]u8)string("fixture-token"), {status = .OK, ok = true, transport_ok = true}
		case 1:
			assert(request.method == .GET && request.url == "http://169.254.169.254/latest/meta-data/iam/security-credentials/")
			assert(
				len(request.headers) == 1 &&
				request.headers[0].name == "X-aws-ec2-metadata-token" &&
				request.headers[0].value == "fixture-token",
			)
			return transmute([]u8)string("fixture-role\n"), {status = .OK, ok = true, transport_ok = true}
		case 2:
			assert(
				request.method == .GET &&
				request.url == "http://169.254.169.254/latest/meta-data/iam/security-credentials/fixture-role",
			)
			assert(
				len(request.headers) == 1 &&
				request.headers[0].name == "X-aws-ec2-metadata-token" &&
				request.headers[0].value == "fixture-token",
			)
		case:
			panic("unexpected metadata request")
		}
	} else {
		assert(request.method == .GET && request.url == "http://169.254.170.2/v2/credentials/fixture" && len(request.headers) == 0)
	}
	if mode == "transport-failure" {
		return nil, {status = .Service_Unavailable, error = surf.http_failure(net.TCP_Recv_Error.Connection_Closed, .Read)}
	}
	if mode == "malformed" {
		return transmute([]u8)string("{bad"), {status = .OK, ok = true, transport_ok = true}
	}
	if mode == "invalid-credentials" {
		return transmute([]u8)string(`{"AccessKeyId":"bad\nkey","SecretAccessKey":"secret","Token":"token"}`), {
			status = .OK,
			ok = true,
			transport_ok = true,
		}
	}
	return transmute([]u8)string(
		`{"Code":"Success","AccessKeyId":"fixture-key","SecretAccessKey":"fixture-secret","Token":"fixture-session","Expiration":"2099-01-01T00:00:00Z"}`,
	), {status = .OK, ok = true, transport_ok = true}
}

main :: proc() {
	assert(len(os.args) == 2)
	mode = os.args[1]
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = mem.tracking_allocator(&tracker),
		array_allocator = mem.tracking_allocator(&tracker),
		block_size = 4096,
	)
	context.temp_allocator = mem.dynamic_arena_allocator(&arena)
	credentials, ok := aws.aws_credentials_with_http(metadata)

	switch mode {
	case "environment", "profile":
		assert(
			ok &&
			credentials.access_key == "fixture-key" &&
			credentials.secret_key == "fixture-secret" &&
			credentials.session_token == "fixture-session" &&
			calls == 0,
		)
	case "ecs":
		assert(ok && credentials.access_key == "fixture-key" && calls == 1)
	case "imds":
		assert(ok && credentials.access_key == "fixture-key" && calls == 3)
	case "partial-env", "partial-profile", "token-only-profile", "oversize", "disabled", "invalid-relative":
		assert(!ok && calls == 0)
	case "transport-failure", "malformed", "invalid-credentials":
		assert(!ok && calls == 1)
	case:
		panic("unknown fixture")
	}

	if mode == "oversize" {
		assert(tracker.total_memory_allocated < 65536, "oversize credential bytes allocated before rejection")
	}

	// Synthetic process-only environment changes prove per-operation rotation;
	// metadata's provider is still fake and no real configuration is consulted.
	if mode == "environment" {
		assert(os.set_env("AWS_ACCESS_KEY_ID", "rotated-key") == nil)
		next, good := aws.aws_credentials_with_http(metadata)
		assert(good && next.access_key == "rotated-key" && calls == 0)
	}

	_, nil_ok := aws.aws_credentials_with_http(nil)
	assert(!nil_ok && calls <= 3)
	mem.dynamic_arena_destroy(&arena)
	assert(tracker.current_memory_allocated == 0)
	fmt.println(mode, "calls", calls, "retained", tracker.current_memory_allocated)
}

package main

import aws "shared:aws"
import "core:encoding/json"
import "core:mem"
import "core:os"
import "core:reflect"
import "core:strings"
import "core:sys/posix"
import "core:testing"
import "core:time"
import surf "shared:surf"

// Unit tests of cmd/qualify/runner.odin: plan, the run state machine, receipts,
// credential checks and expiry instants.
@(test)
plan_is_private_and_does_not_launch_or_reissue_run :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	test.runner.capture = capture_forbidden
	value := planned(&test)
	testing.expect_value(t, phase_of(value), "PREPARED")
	testing.expect(t, !is_true(value, "qualified"))
	info: posix.stat_t
	testing.expect(t, posix.stat(strings.clone_to_cstring(state_file(&test.runner, "scope.json")), &info) == .OK)
	testing.expect_value(t, permission_bits(info.st_mode), 0o600)
	_, again := plan(&test.runner)
	testing.expect_value(t, again, Failure.Run_Already_Exists)
	testing.expect_value(t, test.captures, 0)
}

@(test)
the_documented_example_resource_plan_is_accepted :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	test.runner.capture = capture_forbidden
	text, error := os.read_entire_file("docs/qualification.example.json", context.allocator)
	testing.expect(t, error == nil)
	write_file(test.runner.arguments.resource_plan, string(text))
	value := planned(&test)
	testing.expect_value(t, phase_of(value), "PREPARED")
}

@(test)
scope_refuses_business_resource_paths_and_missing_guards ::proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	updates := []struct {
		name:     string,
		value:    json.Value,
		expected: Failure,
	} {
		{"bucket", "business-data", .Scope_Resource_Invalid},
		{"prefix", "qualification/../business/", .Scope_Resource_Invalid},
		{"expected_account", "wrong", .Scope_Resource_Invalid},
		{"public_access_block_verified", false, .Resources_Not_Ready},
		{"encryption", "none", .Resources_Not_Ready},
	}
	for update in updates {
		resource := resource_default()
		resource[update.name] = update.value
		write_document(test.runner.arguments.resource_plan, resource)
		_, failure := plan(&test.runner)
		testing.expect_value(t, failure, update.expected)
	}
}

@(test)
exact_roundtrip_intents_keep_secrets_out_of_state :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	planned(&test)
	value, failure := command(&test, "run")
	testing.expect_value(t, failure, Failure.None)
	testing.expect(t, actions_are(&test, {"read", "put", "delete"}))
	testing.expect(t, is_true(value, "qualified") && is_true(value, "s3_qualified"))
	put, _ := object_of(value, "put_result")
	removed, _ := object_of(value, "delete_result")
	testing.expect(t, text_is(put, "put_effect", "Response_Received"))
	testing.expect(t, text_is(removed, "delete_effect", "Response_Received"))
	for name in ([]string{"state.json", "receipt.json"}) {
		stored := read_text(state_file(&test.runner, name))
		testing.expect(t, stored != "" && !strings.contains(stored, SECRET))
	}
}

@(test)
readonly_miss_is_not_full_roundtrip_qualification :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test, write = false)
	planned(&test)
	value, failure := command(&test, "run")
	testing.expect_value(t, failure, Failure.None)
	testing.expect(t, actions_are(&test, {"read"}))
	testing.expect_value(t, phase_of(value), "READ_ONLY_CHECKED")
	testing.expect(t, !is_true(value, "qualified"))
}

@(test)
unknown_put_requires_readonly_reconcile_and_never_resends :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	planned(&test)
	launch :: proc(
		runner: ^Runner,
		state: json.Object,
		verb: string,
		environment: Environment,
		deadline: time.Duration,
	) -> (
		json.Object,
		Failure,
	) {
		test := cast(^Test)runner.user
		append(&test.actions, verb)
		if verb == "put" {
			return result(false, "Unverified", "Unknown", "put"), .None
		}
		return result(
			object = "Owned" if verb == "reconcile" else "Absent",
			verb = "delete" if verb == "delete" else "",
		), .None
	}
	test.runner.launch = launch
	value, failure := command(&test, "run")
	testing.expect_value(t, failure, Failure.None)
	testing.expect_value(t, phase_of(value), "PUT_INTENT")
	_, failure = command(&test, "run")
	testing.expect_value(t, failure, Failure.Run_Requires_Review)

	test.runner.launch = launch_absent
	value, failure = command(&test, "reconcile")
	testing.expect_value(t, failure, Failure.None)
	testing.expect_value(t, phase_of(value), "PUT_INTENT")
	test.runner.launch = launch
	value, failure = command(&test, "reconcile")
	testing.expect_value(t, failure, Failure.None)
	testing.expect_value(t, phase_of(value), "PUT_VERIFIED")
	value, failure = command(&test, "cleanup")
	testing.expect_value(t, failure, Failure.None)
	testing.expect(t, is_true(value, "qualified"))
	testing.expect_value(t, count_of(test.actions[:], "put"), 1)
}

@(test)
prior_put_evidence_survives_delete_verification_failure :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	planned(&test)
	test.runner.launch =
	proc(
		runner: ^Runner,
		state: json.Object,
		verb: string,
		environment: Environment,
		deadline: time.Duration,
	) -> (
		json.Object,
		Failure,
	) {
		if verb == "delete" {
			return result(false, "Unverified", "Response_Received", "delete"), .None
		}
		return result(object = "Owned" if verb == "put" else "Absent", verb = "put" if verb == "put" else ""), .None
	}
	value, failure := command(&test, "run")
	testing.expect_value(t, failure, Failure.None)
	testing.expect_value(t, phase_of(value), "DELETE_INTENT")
	put, _ := object_of(value, "put_result")
	removed, _ := object_of(value, "delete_result")
	testing.expect(t, text_is(put, "put_effect", "Response_Received"))
	testing.expect(t, text_is(removed, "delete_effect", "Response_Received"))
	testing.expect(t, !is_true(value, "qualified"))
	test.runner.launch = launch_absent
	value, failure = command(&test, "reconcile")
	testing.expect_value(t, failure, Failure.None)
	testing.expect(t, is_true(value, "qualified"))
}

@(test)
ses_needs_verified_sender_and_unknown_send_never_retries :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test, ses = true)
	test.runner.arguments.ses_identity_verified = false
	_, failure := plan(&test.runner)
	testing.expect_value(t, failure, Failure.Verified_SES_Identity_Required)
	test.runner.arguments.ses_identity_verified = true
	planned(&test)
	test.runner.launch =
	proc(
		runner: ^Runner,
		state: json.Object,
		verb: string,
		environment: Environment,
		deadline: time.Duration,
	) -> (
		json.Object,
		Failure,
	) {
		if verb == "ses" {
			test := cast(^Test)runner.user
			append(&test.actions, verb)
			return result(false, "Unverified", "Unknown", "ses"), .None
		}
		return launch_success(runner, state, verb, environment, deadline)
	}
	value: json.Object
	value, failure = command(&test, "run")
	testing.expect_value(t, failure, Failure.None)
	testing.expect_value(t, phase_of(value), "SES_INTENT")
	testing.expect(t, is_true(value, "s3_qualified") && !is_true(value, "qualified"))
	_, failure = command(&test, "send")
	testing.expect_value(t, failure, Failure.Run_Requires_Review)
	testing.expect_value(t, count_of(test.actions[:], "ses"), 1)
}

@(test)
sts_checks_the_exported_triple_and_rejects_wrong_account :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	planned(&test)
	// A real, trusted file: the CLI is checked before any capture.
	test.runner.arguments.aws_cli = strings.concatenate({test.root, "/fake-aws"})
	write_file(test.runner.arguments.aws_cli, "#!/bin/sh\nexit 1\n", posix.S_IRWXU)
	test.runner.variable = variable_fixed
	test.variables["PATH"] = "/usr/bin:/bin"
	test.variables["LINEAR_API"] = "fake-linear-secret"
	scope := document(&test, "scope.json")

	// kind selects the account the fake identity reports; status the export expiry.
	test.runner.capture =
	proc(
		runner: ^Runner,
		argv: []string,
		environment: map[string]string,
		deadline: time.Duration,
		limit: int,
	) -> (
		int,
		[]u8,
		Failure,
	) {
		test := cast(^Test)runner.user
		test.captures += 1
		exporting := false
		for argument in argv {
			exporting ||= argument == "export-credentials"
		}
		if exporting {
			testing.expect(test.t, "AWS_SECRET_ACCESS_KEY" not_in environment)
			expiration := `,"Expiration":"2000-01-01T00:00:00Z"` if test.status == 1 else ""
			text := strings.concatenate(
				{
					`{"Version":1,"AccessKeyId":"fixture-access","SecretAccessKey":"fake-private-material","SessionToken":null`,
					expiration,
					"}",
				},
			)
			test.exported = transmute([]u8)text
			return 0, test.exported, .None
		}
		testing.expect_value(test.t, environment["AWS_SECRET_ACCESS_KEY"], SECRET)
		return 0, transmute([]u8)strings.concatenate({`{"Account":"`, test.kind, `"}`}), .None
	}
	deadline := test.runner.monotonic(&test.runner) + 10 * time.Second
	test.kind = ACCOUNT
	environment, failure := credentials(&test.runner, scope, deadline)
	testing.expect_value(t, failure, Failure.None)
	testing.expect(t, "LINEAR_API" not_in environment.variables)
	testing.expect(t, "AWS_SESSION_TOKEN" not_in environment.variables)
	testing.expect_value(t, test.captures, 2)
	testing.expect(t, len(test.exported) > 0)
	for octet in test.exported {
		testing.expect_value(t, octet, 0)
	}
	testing.expect_value(t, environment.variables["AWS_SECRET_ACCESS_KEY"], SECRET)

	test.kind = "000000000000"
	_, failure = credentials(&test.runner, scope, deadline)
	testing.expect_value(t, failure, Failure.Account_Not_Verified)
	test.kind = ACCOUNT
	test.status = 1
	_, failure = credentials(&test.runner, scope, deadline)
	testing.expect_value(t, failure, Failure.Credentials_Near_Expiry)
}

@(test)
live_binary_singleton_and_false_success_guards :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	planned(&test)
	test.runner.arguments.live = false
	_, failure := command(&test, "run")
	testing.expect_value(t, failure, Failure.Live_Opt_In_Required)
	test.runner.arguments.live = true
	{
		lock, locked := lock_acquire(test.runner.arguments.state_dir)
		testing.expect_value(t, locked, Failure.None)
		defer lock_release(lock)
		_, failure = command(&test, "run")
		testing.expect_value(t, failure, Failure.Locked)
	}
	// A put that answers without proving ownership is not a success.
	test.runner.launch =
	proc(
		runner: ^Runner,
		state: json.Object,
		verb: string,
		environment: Environment,
		deadline: time.Duration,
	) -> (
		json.Object,
		Failure,
	) {
		test := cast(^Test)runner.user
		append(&test.actions, verb)
		return result(object = "Unverified" if verb == "put" else "Absent"), .None
	}
	value: json.Object
	value, failure = command(&test, "run")
	testing.expect_value(t, failure, Failure.None)
	testing.expect_value(t, phase_of(value), "PUT_INTENT")
	testing.expect(t, actions_are(&test, {"read", "put"}))
	write_file(state_file(&test.runner, PROBE_NAME), "#!/bin/sh\nexit 1\n", posix.S_IRWXU)
	_, failure = command(&test, "run")
	testing.expect_value(t, failure, Failure.Run_Binding_Mismatch)
}

@(test)
the_planned_probe_is_a_private_copy :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	planned(&test)
	copy := state_file(&test.runner, "probe")
	info: posix.stat_t
	testing.expect(t, posix.lstat(strings.clone_to_cstring(copy), &info) == .OK)
	testing.expect(t, posix.S_ISREG(info.st_mode))
	testing.expect_value(t, permission_bits(info.st_mode), 0o700)
	state := document(&test, "state.json")
	testing.expect(t, text_is(state, "binary", copy))
	testing.expect(t, text_is(state, "binary_sha256", sha256_hex(transmute([]u8)read_text(copy))))
	testing.expect(t, text_is(state, "binary_source", test.runner.arguments.binary))
	// The original no longer matters once the copy is made.
	write_file(test.runner.arguments.binary, "#!/bin/sh\nexit 1\n", posix.S_IRWXU)
	_, failure := command(&test, "run")
	testing.expect_value(t, failure, Failure.None)
	testing.expect(t, len(test.actions) > 0)
}

@(test)
a_state_bound_to_an_outside_probe_is_refused :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	planned(&test)
	test.runner.launch = launch_forbidden
	test.runner.capture = capture_forbidden
	// Same bytes, same digest: only the path differs.
	state := document(&test, "state.json")
	state["binary"] = test.runner.arguments.binary
	write_document(state_file(&test.runner, "state.json"), state)
	_, failure := command(&test, "run")
	testing.expect_value(t, failure, Failure.Run_Binding_Mismatch)
	_, launched := native(&test.runner, state, "read", {}, test.runner.monotonic(&test.runner) + 10 * time.Second)
	testing.expect_value(t, launched, Failure.Run_Binding_Mismatch)
	testing.expect_value(t, test.captures, 0)
	testing.expect_value(t, len(test.actions), 0)
}

@(test)
the_aws_cli_must_be_absolute_and_trusted :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	planned(&test)
	test.runner.variable = variable_fixed
	test.variables["PATH"] = "/usr/bin:/bin"
	test.runner.capture = capture_forbidden
	scope := document(&test, "scope.json")
	deadline := test.runner.monotonic(&test.runner) + 10 * time.Second

	test.runner.arguments.aws_cli = "fake-aws"
	_, failure := credentials(&test.runner, scope, deadline)
	testing.expect_value(t, failure, Failure.AWS_CLI_Required)

	cli := strings.concatenate({test.root, "/fake-aws"})
	write_file(cli, "#!/bin/sh\nexit 1\n", {.IRUSR, .IWUSR, .IXUSR, .IWGRP, .IWOTH})
	test.runner.arguments.aws_cli = cli
	_, failure = credentials(&test.runner, scope, deadline)
	testing.expect_value(t, failure, Failure.AWS_CLI_Required)

	test.runner.arguments.aws_cli = strings.concatenate({test.root, "/missing-aws"})
	_, failure = credentials(&test.runner, scope, deadline)
	testing.expect_value(t, failure, Failure.AWS_CLI_Required)
	testing.expect_value(t, test.captures, 0)

	// A link to a trusted CLI is resolved, and only the resolved file is run.
	write_file(cli, "#!/bin/sh\nexit 1\n", posix.S_IRWXU)
	link := strings.concatenate({test.root, "/aws-link"})
	testing.expect(t, posix.symlink(strings.clone_to_cstring(cli), strings.clone_to_cstring(link)) == .OK)
	test.runner.arguments.aws_cli = link
	test.runner.capture =
	proc(
		runner: ^Runner,
		argv: []string,
		environment: map[string]string,
		deadline: time.Duration,
		limit: int,
	) -> (
		int,
		[]u8,
		Failure,
	) {
		test := cast(^Test)runner.user
		test.captures += 1
		test.verb = argv[0]
		return 1, nil, .None
	}
	_, failure = credentials(&test.runner, scope, deadline)
	testing.expect_value(t, failure, Failure.Credential_Export_Failed)
	testing.expect_value(t, test.captures, 1)
	testing.expect_value(t, test.verb, cli)
}

@(test)
real_child_output_limit_redacts_before_mutation :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(
		&test,
		script = "#!/bin/sh\ni=0\nwhile [ $i -lt 2000 ]; do printf fake-private-material; i=$((i+1)); done\n",
	)
	planned(&test)
	test.runner.launch = native
	value, failure := command(&test, "run")
	testing.expect_value(t, failure, Failure.None)
	testing.expect_value(t, phase_of(value), "READ_INTENT")
	testing.expect(t, !is_true(value, "qualified"))
	testing.expect(t, text_is(value, "reason", "NATIVE_OUTCOME_UNKNOWN"))
	stored := read_text(state_file(&test.runner, "receipt.json"))
	testing.expect(t, stored != "" && !strings.contains(stored, SECRET))
}

@(test)
instants_need_an_explicit_zone_and_apply_it :: proc(t: ^testing.T) {
	base, base_ok := instant_parse("2030-01-02T03:04:05Z")
	testing.expect(t, base_ok)
	testing.expect_value(t, time.time_to_unix(base), 1893553445)
	// Keep this list identical to the other expiry-parser test.
	for text in ([]string{
		"2030-01-02T03:04:05+00:00",
		"2030-01-02T03:04:05.1Z",
		"2030-01-02T03:04:05.123456789Z",
		"2030-01-02T03:04:05.123456+00:00",
		"2030-01-02T05:04:05.25+02:00",
		"2030-01-02T05:04:05.9+02:00",
		"2030-01-01T22:04:05-05:00",
	}) {
		instant, ok := instant_parse(text)
		testing.expect(t, ok && instant == base, text)
	}
	// Keep this list identical to the other expiry-parser test.
	for text in ([]string{
		"",
		"invalid",
		"2030-01-02T03:04:05",
		"2030-01-02T03:04:05.12",
		"2030-01-02 03:04:05Z",
		"2030-13-02T03:04:05Z",
		"2030-02-30T03:04:05Z",
		"2030-01-02T03:04:05.Z",
		"2030-01-02T03:04:05+0000",
		"2030-01-02T03:04:05+24:00",
		"2030-01-02T03:04:05Zjunk",
	}) {
		_, ok := instant_parse(text)
		testing.expect(t, !ok, text)
	}
	fraction := strings.repeat("1", 50)
	defer delete(fraction)
	long := strings.concatenate({"2030-01-02T03:04:05.", fraction, "Z"})
	defer delete(long)
	_, long_ok := instant_parse(long)
	testing.expect(t, !long_ok, "a 65-byte instant")
}

@(test)
ses_without_write_access_is_refused_at_plan :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test, write = false, ses = true)
	_, failure := plan(&test.runner)
	testing.expect_value(t, failure, Failure.SES_Policy_Invalid)
	testing.expect(t, !path_present(state_file(&test.runner, "scope.json")))
}

@(test)
an_interrupted_plan_can_be_planned_again :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	lock, _ := lock_acquire(test.runner.arguments.state_dir)
	lock_release(lock)
	write_file(state_file(&test.runner, "scope.json"), "{}")
	planned(&test)
	value, failure := command(&test, "run")
	testing.expect_value(t, failure, Failure.None)
	testing.expect_value(t, phase_of(value), "COMPLETE")
}

@(test)
a_leftover_policy_is_removed_by_an_unbound_plan :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	lock, _ := lock_acquire(test.runner.arguments.state_dir)
	lock_release(lock)
	write_file(state_file(&test.runner, "credential-policy.json"), "{}")
	planned(&test)
	testing.expect(t, !path_present(state_file(&test.runner, "credential-policy.json")))
	value, failure := command(&test, "run")
	testing.expect_value(t, failure, Failure.None)
	testing.expect_value(t, phase_of(value), "COMPLETE")
}

@(test)
a_verified_delete_completes_in_one_save :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test)
	planned(&test)
	state := document(&test, "state.json")
	_, stopped, failure := action(
		&test.runner,
		&state,
		"delete",
		"DELETE_INTENT",
		"COMPLETE",
		{},
		time.Minute,
		qualifies_s3 = true,
	)
	testing.expect_value(t, failure, Failure.None)
	testing.expect(t, !stopped)
	saved := document(&test, "state.json")
	testing.expect_value(t, phase_of(saved), "COMPLETE")
	testing.expect(t, is_true(saved, "s3_qualified"))
}

@(test)
result_tables_follow_the_library_enums :: proc(t: ^testing.T) {
	cases := []struct {
		name:  string,
		table: []string,
		type:  typeid,
	} {
		{"CREDENTIAL_KINDS", CREDENTIAL_KINDS, aws.Credential_Error_Kind},
		{"S3_KINDS", S3_KINDS, aws.S3_Error},
		{"SES_KINDS", SES_KINDS, aws.SES_Error},
		{"EFFECTS", EFFECTS, surf.HTTP_Write_Effect},
	}
	for item in cases {
		names := reflect.enum_field_names(item.type)
		testing.expectf(t, len(names) == len(item.table), "%s has %d names, the enum %d", item.name, len(item.table), len(names))
		for name, index in names {
			testing.expectf(t, index < len(item.table) && item.table[index] == name, "%s[%d] should be %s", item.name, index, name)
		}
	}
}

@(test)
environment_wipe_zeroes_only_the_key_material :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	environment := Environment {
		variables = make(map[string]string),
	}
	for name in SECRET_VARIABLES {
		environment.variables[name] = strings.clone("fake-private-material")
	}
	environment.variables["PATH"] = strings.clone("/usr/bin:/bin")
	environment_wipe(&environment)
	for name in SECRET_VARIABLES {
		value := environment.variables[name]
		testing.expect_value(t, len(value), len("fake-private-material"))
		for octet in transmute([]u8)value {
			testing.expect_value(t, octet, 0)
		}
	}
	testing.expect_value(t, environment.variables["PATH"], "/usr/bin:/bin")
}

QUALIFY_COPY_ACCESS :: "fixture-access"
QUALIFY_COPY_SECRET :: "fixture-secret-key"
QUALIFY_COPY_TOKEN :: "fixture-session-token"

Qualify_Copy_Probe :: struct {
	backing:     mem.Allocator,
	access:      int,
	secret:      int,
	token:       int,
	saw_access:  bool,
	saw_secret:  bool,
	refused:     int,
	access_copy: []byte,
	secret_copy: []byte,
}

qualify_copy_variable :: proc(_: ^Runner, name: string) -> (string, bool) {
	switch name {
	case "AWS_ACCESS_KEY_ID":
		return QUALIFY_COPY_ACCESS, true
	case "AWS_SECRET_ACCESS_KEY":
		return QUALIFY_COPY_SECRET, true
	case "AWS_SESSION_TOKEN":
		return QUALIFY_COPY_TOKEN, true
	case "AWS_CREDENTIAL_EXPIRATION":
		return "2099-01-01T00:00:00Z", true
	}
	return "", false
}

qualify_copy_allocate :: proc(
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
	probe := cast(^Qualify_Copy_Probe)data
	if (mode == .Alloc || mode == .Alloc_Non_Zeroed) && size == probe.token && probe.saw_access && probe.saw_secret {
		probe.refused += 1
		return nil, .Out_Of_Memory
	}
	bytes, error := probe.backing.procedure(probe.backing.data, mode, size, alignment, old_memory, old_size, loc)
	if error == nil && (mode == .Alloc || mode == .Alloc_Non_Zeroed) {
		if size == probe.access && !probe.saw_access {
			probe.saw_access = true
			probe.access_copy = bytes
		} else if size == probe.secret && !probe.saw_secret {
			probe.saw_secret = true
			probe.secret_copy = bytes
		}
	}
	return bytes, error
}

@(test)
a_failed_credential_copy_is_not_a_temporary_environment :: proc(t: ^testing.T) {
	test: Test
	backing := test_begin(&test, t)
	defer test_end(&test)
	probe := Qualify_Copy_Probe {
		backing = backing,
		access  = len(QUALIFY_COPY_ACCESS),
		secret  = len(QUALIFY_COPY_SECRET),
		token   = len(QUALIFY_COPY_TOKEN),
	}
	context.allocator = {
		procedure = qualify_copy_allocate,
		data      = &probe,
	}
	runner := Runner {
		variable = qualify_copy_variable,
	}
	variables, _, failure := temporary_environment(&runner, nil)
	testing.expect_value(t, failure, .System)
	testing.expect(t, variables == nil)
	testing.expect_value(t, probe.refused, 1)
	for copy in ([][]byte{probe.access_copy, probe.secret_copy}) {
		testing.expect(t, len(copy) > 0)
		for octet in copy {
			testing.expect_value(t, octet, 0)
		}
	}
}

@(test)
phase_gates_refuse_the_wrong_command :: proc(t: ^testing.T) {
	test: Test
	context.allocator = test_begin(&test, t)
	defer test_end(&test)
	fixture(&test, ses = true)
	planned(&test)

	refused := []struct {
		command, phase: string,
	}{
		{"cleanup", "DELETE_INTENT"},
		{"cleanup", "PUT_INTENT"},
		{"send", "PREPARED"},
		{"send", "PUT_VERIFIED"},
		{"send", "COMPLETE"},
	}
	for item in refused {
		state := document(&test, "state.json")
		state["phase"] = item.phase
		write_document(state_file(&test.runner, "state.json"), state)
		_, failure := command(&test, item.command)
		testing.expect_value(t, failure, Failure.Run_Requires_Review)
		testing.expect_value(t, phase_of(document(&test, "state.json")), item.phase)
		testing.expect_value(t, len(test.actions), 0)
	}

	state := document(&test, "state.json")
	state["phase"] = "S3_COMPLETE"
	write_document(state_file(&test.runner, "state.json"), state)
	value, failure := command(&test, "send")
	testing.expect_value(t, failure, Failure.None)
	testing.expect_value(t, count_of(test.actions[:], "ses"), 1)
	testing.expect_value(t, phase_of(value), "COMPLETE")
	_, failure = command(&test, "send")
	testing.expect_value(t, failure, Failure.Run_Requires_Review)
	testing.expect_value(t, count_of(test.actions[:], "ses"), 1)
}

@(test)
qualification_refuses_china_and_govcloud_roles :: proc(t: ^testing.T) {
	// role_valid concatenates the prefix. The suite fails on leaks, so this uses the temp allocator.
	context.allocator = context.temp_allocator
	account := "123456789012"
	testing.expect(t, role_valid("arn:aws:iam::123456789012:role/qualification", account))
	testing.expect(t, !role_valid("arn:aws-cn:iam::123456789012:role/qualification", account))
	testing.expect(t, !role_valid("arn:aws-us-gov:iam::123456789012:role/qualification", account))
}

package aws

import "core:fmt"
import "core:mem"
import "core:os"
import "core:strings"
import "core:testing"
import "core:time"

// Seeded single-thread schedules for the credential cache. The blocking
// credential_lease waiter path stays covered by the unit tests and by
// tests/stress/credential_cache_test.odin.
//
// The provider runs with the mutex released. Its callback, chosen from the
// seed, leases, releases, jumps the clock, or starts a second refresh.

FUZZ_CACHE_SEED :: 0x6a09e667f3bcc909
FUZZ_CACHE_ROUNDS :: 500
FUZZ_CACHE_TRIPLE :: 27

Fuzz_Cache_Outcome :: enum {
	Success,
	Fail,
	Expired,
}

Fuzz_Cache_Generation :: struct {
	access, secret, token: string,
	expires:               time.Time,
	readers:               int,
	retired, erased:       bool,
}

Fuzz_Cache_Held :: struct {
	lease:   Credential_Lease,
	index:   int,
	storage: rawptr,
}

Fuzz_Cache :: struct {
	fuzz:              Fuzz,
	now:               time.Time,
	cache:             Credential_Cache,
	outcome:           Fuzz_Cache_Outcome,
	pending_access:    string,
	pending_secret:    string,
	pending_token:     string,
	document_expires:  time.Time,
	provider_entered:  bool,
	in_provider:       bool,
	next_id:           int,
	current:           int,
	expired_source:    Credential_Source,
	generations:       [dynamic]Fuzz_Cache_Generation,
	held:              [dynamic]Fuzz_Cache_Held,
	trace:             [dynamic]string,
	problem:           string,
	backing:           mem.Allocator,
	triple_live:       int,
	unwiped:           bool,
	freed_while_held:  bool,
}

fuzz_cache_state: ^Fuzz_Cache

@(test)
fuzz_credential_cache_matches_its_model :: proc(t: ^testing.T) {
	if size_of(Credential_Snapshot) == FUZZ_CACHE_TRIPLE {
		fuzz_ok(t, false, 0, "snapshot struct is the same size as its storage")
		return
	}
	saved := credential_test_env_push()
	defer credential_test_env_pop(saved)
	directory, directory_error := os.make_directory_temp("", "aws-fuzz-cache-*", context.allocator)
	if !fuzz_ok(t, directory_error == nil, 0, "temp directory") {
		return
	}
	defer delete(directory)
	defer os.remove_all(directory)
	credential_test_absent(directory)
	os.set_env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/credentials/fixture")

	state := Fuzz_Cache {
		fuzz     = fuzz_open(FUZZ_CACHE_SEED),
		now      = time.unix(1_704_067_200, 0),
		current  = -1,
		next_id  = 1,
		backing  = context.allocator,
	}
	fuzz_cache_state = &state
	defer fuzz_cache_state = nil
	defer fuzz_cache_finish(&state)

	init_error := fuzz_cache_init(&state)
	if !fuzz_ok(t, init_error.kind == .None, 0, "init") {
		return
	}
	rounds := fuzz_rounds(FUZZ_CACHE_ROUNDS)
	for round in 0 ..< rounds {
		fuzz_cache_step(&state)
		if state.problem != "" {
			fuzz_ok(t, false, round, state.problem)
			return
		}
	}
}

fuzz_cache_init :: proc(state: ^Fuzz_Cache) -> Credential_Error {
	return credential_cache_init(
		&state.cache,
		fuzz_cache_http,
		fuzz_cache_clock,
		state,
		{.ECS},
		{procedure = fuzz_cache_allocate, data = state},
	)
}

fuzz_cache_finish :: proc(state: ^Fuzz_Cache) {
	for len(state.held) > 0 {
		item := state.held[0]
		ordered_remove(&state.held, 0)
		credential_lease_release(&state.cache, &item.lease)
	}
	credential_cache_destroy(&state.cache)
	fuzz_cache_reset(state)
	delete(state.generations)
	delete(state.held)
	delete(state.trace)
	fuzz_cache_drop_pending(state)
}

fuzz_cache_clock :: proc(data: rawptr) -> time.Time {
	return (cast(^Fuzz_Cache)data).now
}

fuzz_cache_allocate :: proc(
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
	state := cast(^Fuzz_Cache)data
	if mode == .Free && old_memory != nil && old_size == FUZZ_CACHE_TRIPLE {
		if !fuzz_cache_wiped(old_memory, old_size) {
			state.unwiped = true
		}
		for item in state.held {
			if item.storage == old_memory {
				state.freed_while_held = true
			}
		}
		raw := ([^]u8)(old_memory)
		for index in 0 ..< old_size {
			raw[index] = 0xA5
		}
		if state.triple_live > 0 {
			state.triple_live -= 1
		}
	}
	result, err := state.backing.procedure(
		state.backing.data,
		mode,
		size,
		alignment,
		old_memory,
		old_size,
		loc,
	)
	allocated := mode == .Alloc || mode == .Alloc_Non_Zeroed
	if err == nil && allocated && size == FUZZ_CACHE_TRIPLE {
		state.triple_live += 1
	}
	return result, err
}

fuzz_cache_seconds :: proc(seconds: int) -> time.Duration {
	return time.Duration(i64(seconds) * i64(time.Second))
}

// One arm lands on the expiry skew. A lease one second past it is then reachable.
fuzz_cache_advance :: proc(state: ^Fuzz_Cache) -> int {
	switch int(fuzz_next(&state.fuzz) % 4) {
	case 0:
		return 1
	case 1:
		return int(fuzz_next(&state.fuzz) % 61)
	case 2:
		return int(fuzz_next(&state.fuzz) % (3 * 3600 + 1))
	}
	if !fuzz_cache_usable(state, state.current) {
		return int(fuzz_next(&state.fuzz) % 60)
	}
	remaining := time.diff(state.now, state.generations[state.current].expires)
	target := remaining - CREDENTIAL_EXPIRY_SKEW
	if target <= 0 {
		return 1
	}
	return int(i64(target) / i64(time.Second))
}

fuzz_cache_wiped :: proc(memory: rawptr, size: int) -> bool {
	raw := ([^]u8)(memory)
	for index in 0 ..< size {
		if raw[index] != 0 {
			return false
		}
	}
	return true
}

fuzz_cache_http :: proc(request: HTTP_Request) -> ([]u8, HTTP_Result) {
	state := fuzz_cache_state
	state.provider_entered = true
	started := state.now
	switch state.outcome {
	case .Success:
		state.document_expires = time.time_add(started, 2 * time.Hour)
	case .Expired:
		state.document_expires = time.time_add(started, -1 * time.Hour)
	case .Fail:
		state.document_expires = {}
	}
	if !state.in_provider {
		state.in_provider = true
		fuzz_cache_callback(state)
		state.in_provider = false
	}
	if state.outcome == .Fail || state.problem != "" {
		return nil, {}
	}
	body := fmt.tprintf(
		`{{"Code":"Success","AccessKeyId":"%s","SecretAccessKey":"%s","Token":"%s","Expiration":"%s"}}`,
		state.pending_access,
		state.pending_secret,
		state.pending_token,
		fuzz_cache_stamp(state.document_expires),
	)
	return transmute([]u8)body, {ok = true, status = 200, transport_ok = true}
}

fuzz_cache_stamp :: proc(instant: time.Time) -> string {
	year, month, day := time.date(instant)
	hour, minute, second := time.clock(instant)
	return fmt.tprintf(
		"%04d-%02d-%02dT%02d:%02d:%02dZ",
		year,
		int(month),
		day,
		hour,
		minute,
		second,
	)
}

fuzz_cache_callback :: proc(state: ^Fuzz_Cache) {
	if state.problem != "" {
		return
	}
	switch int(fuzz_next(&state.fuzz) % 4) {
	case 0:
		fuzz_cache_trace(state, "cb-lease")
		fuzz_cache_lease(state)
	case 1:
		fuzz_cache_trace(state, "cb-release")
		fuzz_cache_release(state)
	case 2:
		fuzz_cache_trace(state, "cb-jump")
		seconds := int(fuzz_next(&state.fuzz) % (3 * 3600)) + 1
		state.now = time.time_add(state.now, fuzz_cache_seconds(seconds))
	case 3:
		fuzz_cache_trace(state, "cb-refresh")
		error := credential_refresh(&state.cache)
		if error.kind != .Busy {
			fuzz_cache_set_problem(state, fmt.tprintf("nested refresh %v", error.kind))
		}
	}
}

fuzz_cache_step :: proc(state: ^Fuzz_Cache) {
	switch int(fuzz_next(&state.fuzz) % 5) {
	case 0:
		fuzz_cache_trace(state, "lease")
		fuzz_cache_lease(state)
	case 1:
		fuzz_cache_trace(state, "release")
		fuzz_cache_release(state)
	case 2:
		fuzz_cache_trace(state, "refresh")
		fuzz_cache_refresh(state)
	case 3:
		fuzz_cache_trace(state, "advance")
		state.now = time.time_add(state.now, fuzz_cache_seconds(fuzz_cache_advance(state)))
	case 4:
		fuzz_cache_trace(state, "destroy")
		fuzz_cache_destroy(state)
	}
	if state.problem == "" {
		fuzz_cache_consistent(state)
	}
}

fuzz_cache_lease :: proc(state: ^Fuzz_Cache) {
	if state.problem != "" {
		return
	}
	lease, error := credential_lease_cached(&state.cache)
	if fuzz_cache_usable(state, state.current) {
		gen := state.generations[state.current]
		if error.kind != .None {
			fuzz_cache_set_problem(state, "usable credentials were not leased")
			return
		}
		same := lease.access_key == gen.access && lease.secret_key == gen.secret && lease.session_token == gen.token
		if !same || lease.snapshot == nil || len(lease.snapshot.storage) != FUZZ_CACHE_TRIPLE {
			credential_lease_release(&state.cache, &lease)
			fuzz_cache_set_problem(state, "lease mixed a generation")
			return
		}
		state.generations[state.current].readers += 1
		storage := raw_data(lease.snapshot.storage)
		append(&state.held, Fuzz_Cache_Held{lease, state.current, storage})
		return
	}
	if error.kind == .None {
		credential_lease_release(&state.cache, &lease)
		fuzz_cache_set_problem(state, "lease handed out for expired credentials")
		return
	}
	if state.current >= 0 || state.expired_source != .None {
		if error.kind != .Expired {
			fuzz_cache_set_problem(state, fmt.tprintf("expected Expired, got %v", error.kind))
		}
		return
	}
	if error.kind != .Unavailable {
		fuzz_cache_set_problem(state, fmt.tprintf("expected Unavailable, got %v", error.kind))
	}
}

fuzz_cache_release :: proc(state: ^Fuzz_Cache) {
	if state.problem != "" || len(state.held) == 0 {
		return
	}
	pick := int(fuzz_next(&state.fuzz) % u64(len(state.held)))
	item := state.held[pick]
	ordered_remove(&state.held, pick)
	index := item.index
	if state.generations[index].readers <= 0 {
		fuzz_cache_set_problem(state, "release with no reader")
		return
	}
	state.generations[index].readers -= 1
	credential_lease_release(&state.cache, &item.lease)
	retired := state.generations[index].retired
	if retired && state.generations[index].readers == 0 {
		state.generations[index].erased = true
	}
}

fuzz_cache_refresh :: proc(state: ^Fuzz_Cache) {
	if state.problem != "" {
		return
	}
	due := fuzz_cache_due(state)
	state.provider_entered = false
	if due {
		fuzz_cache_prepare(state)
	}
	error := credential_refresh(&state.cache)
	if state.problem != "" {
		fuzz_cache_drop_pending(state)
		return
	}
	if !due {
		if error.kind != .None || state.provider_entered {
			fuzz_cache_set_problem(state, "refresh ran before it was due")
		}
		return
	}
	if !state.provider_entered {
		fuzz_cache_drop_pending(state)
		fuzz_cache_set_problem(state, "a due refresh did not call the provider")
		return
	}
	published := state.outcome == .Success && time.diff(state.now, state.document_expires) > CREDENTIAL_EXPIRY_SKEW
	if published {
		if error.kind != .None {
			fuzz_cache_set_problem(state, fmt.tprintf("publish returned %v", error.kind))
		}
	} else if state.outcome == .Fail {
		if error.kind != .Unavailable {
			fuzz_cache_set_problem(state, fmt.tprintf("failed refresh returned %v", error.kind))
		}
	} else if error.kind != .Expired {
		fuzz_cache_set_problem(state, fmt.tprintf("expired refresh returned %v", error.kind))
	}
	fuzz_cache_apply(state, published)
}

fuzz_cache_prepare :: proc(state: ^Fuzz_Cache) {
	switch int(fuzz_next(&state.fuzz) % 3) {
	case 0:
		state.outcome = .Success
	case 1:
		state.outcome = .Fail
	case 2:
		state.outcome = .Expired
	}
	id := state.next_id
	state.next_id += 1
	state.pending_access = fmt.aprintf("k%08d", id)
	state.pending_secret = fmt.aprintf("s%08d", id)
	state.pending_token = fmt.aprintf("t%08d", id)
}

fuzz_cache_apply :: proc(state: ^Fuzz_Cache, published: bool) {
	if published {
		if state.current >= 0 {
			fuzz_cache_retire(state, state.current)
		}
		append(
			&state.generations,
			Fuzz_Cache_Generation {
				access = state.pending_access,
				secret = state.pending_secret,
				token = state.pending_token,
				expires = state.document_expires,
			},
		)
		state.pending_access = ""
		state.pending_secret = ""
		state.pending_token = ""
		state.current = len(state.generations) - 1
		state.expired_source = .None
		return
	}
	fuzz_cache_drop_pending(state)
	if state.current >= 0 && !fuzz_cache_usable(state, state.current) {
		source := Credential_Source.ECS
		fuzz_cache_retire(state, state.current)
		state.current = -1
		state.expired_source = source
	}
}

fuzz_cache_retire :: proc(state: ^Fuzz_Cache, index: int) {
	state.generations[index].retired = true
	if state.generations[index].readers == 0 {
		state.generations[index].erased = true
	}
}

fuzz_cache_destroy :: proc(state: ^Fuzz_Cache) {
	if state.problem != "" {
		return
	}
	busy := len(state.held) > 0
	error := credential_cache_destroy(&state.cache)
	if busy {
		if error.kind != .Busy {
			fuzz_cache_set_problem(state, fmt.tprintf("destroy returned %v while leases are held", error.kind))
		}
		return
	}
	if error.kind != .None {
		fuzz_cache_set_problem(state, fmt.tprintf("destroy returned %v", error.kind))
		return
	}
	if state.triple_live != 0 {
		fuzz_cache_set_problem(state, "destroy left snapshot storage")
		return
	}
	fuzz_cache_reset(state)
	init_error := fuzz_cache_init(state)
	if init_error.kind != .None {
		fuzz_cache_set_problem(state, "re-init after destroy failed")
	}
}

fuzz_cache_reset :: proc(state: ^Fuzz_Cache) {
	for gen in state.generations {
		delete(gen.access)
		delete(gen.secret)
		delete(gen.token)
	}
	clear(&state.generations)
	state.current = -1
	state.expired_source = .None
}

fuzz_cache_drop_pending :: proc(state: ^Fuzz_Cache) {
	delete(state.pending_access)
	delete(state.pending_secret)
	delete(state.pending_token)
	state.pending_access = ""
	state.pending_secret = ""
	state.pending_token = ""
}

fuzz_cache_due :: proc(state: ^Fuzz_Cache) -> bool {
	if !fuzz_cache_usable(state, state.current) {
		return true
	}
	remaining := time.diff(state.now, state.generations[state.current].expires)
	return remaining <= CREDENTIAL_REFRESH_MARGIN + CREDENTIAL_EXPIRY_SKEW
}

fuzz_cache_usable :: proc(state: ^Fuzz_Cache, index: int) -> bool {
	if index < 0 || index >= len(state.generations) {
		return false
	}
	gen := state.generations[index]
	if gen.retired || gen.erased {
		return false
	}
	return time.diff(state.now, gen.expires) > CREDENTIAL_EXPIRY_SKEW
}

fuzz_cache_consistent :: proc(state: ^Fuzz_Cache) {
	if state.freed_while_held {
		fuzz_cache_set_problem(state, "retired storage was freed while a lease held it")
		return
	}
	if state.unwiped {
		fuzz_cache_set_problem(state, "snapshot storage was freed before it was wiped")
		return
	}
	live := 0
	readers := 0
	for gen in state.generations {
		readers += gen.readers
		if !gen.erased {
			live += 1
		}
		if gen.erased && gen.readers > 0 {
			fuzz_cache_set_problem(state, "erased generation still has a reader")
			return
		}
		if gen.retired && gen.readers == 0 && !gen.erased {
			fuzz_cache_set_problem(state, "last release did not wipe the retired snapshot")
			return
		}
	}
	if readers != len(state.held) {
		fuzz_cache_set_problem(state, "held leases do not match generation readers")
		return
	}
	if live != state.triple_live {
		fuzz_cache_set_problem(state, fmt.tprintf("live snapshots %d, allocator %d", live, state.triple_live))
		return
	}
	for item in state.held {
		gen := state.generations[item.index]
		same :=
			item.lease.access_key == gen.access &&
			item.lease.secret_key == gen.secret &&
			item.lease.session_token == gen.token
		if !same || gen.erased {
			fuzz_cache_set_problem(state, "held lease does not match its generation")
			return
		}
	}
}

fuzz_cache_trace :: proc(state: ^Fuzz_Cache, step: string) {
	if len(state.trace) == 24 {
		ordered_remove(&state.trace, 0)
	}
	append(&state.trace, step)
}

fuzz_cache_set_problem :: proc(state: ^Fuzz_Cache, detail: string) {
	if state.problem != "" {
		return
	}
	joined := strings.join(state.trace[:], " ", context.temp_allocator)
	state.problem = fmt.tprintf("%s | %s", detail, joined)
}

package aws

import "core:testing"

// Deterministic random inputs for everything that parses text from outside. The properties:
// nothing indexes out of range, and an accepted value has the shape its check promises.
// AWS_FUZZ_SEED overrides every test; the default keeps the historical streams.
FUZZ_SEED_DEFAULT :: 0x243f6a8885a308d3
AWS_FUZZ_SEED :: #config(AWS_FUZZ_SEED, FUZZ_SEED_DEFAULT)
AWS_FUZZ_ROUNDS :: #config(AWS_FUZZ_ROUNDS, 0)

Fuzz :: struct {
	state: u64,
}

// The historical seed when task check leaves AWS_FUZZ_SEED at its default, and
// that seed mixed with the historical one when a run chooses another.
fuzz_open :: proc(historical: u64) -> Fuzz {
	if AWS_FUZZ_SEED == FUZZ_SEED_DEFAULT {
		return {historical}
	}
	return {AWS_FUZZ_SEED ~ historical}
}

// AWS_FUZZ_ROUNDS replaces a test's own count. Zero keeps the historical count.
fuzz_rounds :: proc(historical: int) -> int {
	if AWS_FUZZ_ROUNDS > 0 {
		return AWS_FUZZ_ROUNDS
	}
	return historical
}

// A failed property names the seed and the round, so task fuzz -- --seed replays it.
fuzz_ok :: proc(t: ^testing.T, condition: bool, round: int, detail: string, loc := #caller_location) -> bool {
	if condition {
		return true
	}
	testing.expectf(t, false, "seed=%d round=%d %s", AWS_FUZZ_SEED, round, detail, loc = loc)
	return false
}

fuzz_next :: proc(fuzz: ^Fuzz) -> u64 {
	fuzz.state ~= fuzz.state << 13
	fuzz.state ~= fuzz.state >> 7
	fuzz.state ~= fuzz.state << 17
	return fuzz.state
}

// Text biased towards the characters the parsers give meaning to.
fuzz_text :: proc(fuzz: ^Fuzz, limit: int, alphabet: string) -> string {
	size := int(fuzz_next(fuzz) % u64(limit + 1))
	buffer := make([]u8, size, context.temp_allocator)
	for &character in buffer {
		choice := fuzz_next(fuzz)
		if choice % 4 == 0 {
			character = u8(choice >> 8)
		} else {
			character = alphabet[int(choice >> 8) % len(alphabet)]
		}
	}
	return string(buffer)
}

// A valid sample with up to two random edits, so that both sides of a check are
// reached often.
fuzz_mutate :: proc(fuzz: ^Fuzz, seed: string, alphabet: string) -> string {
	buffer := make([dynamic]u8, context.temp_allocator)
	append(&buffer, seed)
	for _ in 0 ..< int(fuzz_next(fuzz) % 3) {
		choice := fuzz_next(fuzz)
		at := int(choice >> 8) % (len(buffer) + 1)
		character := alphabet[int(choice >> 24) % len(alphabet)]
		if choice % 8 == 0 {
			character = u8(choice >> 40)
		}
		switch choice % 3 {
		case 0:
			if at < len(buffer) {
				buffer[at] = character
			}
		case 1:
			inject_at(&buffer, at, character)
		case 2:
			if at < len(buffer) {
				ordered_remove(&buffer, at)
			}
		}
	}
	return string(buffer[:])
}

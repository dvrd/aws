package aws

import "core:testing"

FUZZ_SEED_DEFAULT :: 0x243f6a8885a308d3
AWS_FUZZ_SEED :: #config(AWS_FUZZ_SEED, FUZZ_SEED_DEFAULT)
AWS_FUZZ_ROUNDS :: #config(AWS_FUZZ_ROUNDS, 0)

Fuzz :: struct {
	state: u64,
}

fuzz_open :: proc(historical: u64) -> Fuzz {
	if AWS_FUZZ_SEED == FUZZ_SEED_DEFAULT {
		return {historical}
	}
	return {AWS_FUZZ_SEED ~ historical}
}

fuzz_rounds :: proc(historical: int) -> int {
	if AWS_FUZZ_ROUNDS > 0 {
		return AWS_FUZZ_ROUNDS
	}
	return historical
}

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

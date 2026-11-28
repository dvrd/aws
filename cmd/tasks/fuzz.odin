package main

import "core:fmt"
import "core:strconv"
import "core:time"

// Parses task fuzz arguments. A missing seed is chosen by the caller from the clock.
fuzz_parse :: proc(arguments: []string) -> (seed: u64, seed_set: bool, rounds: int, rounds_set: bool, ok: bool) {
	index := 0
	for index < len(arguments) {
		switch arguments[index] {
		case "--seed":
			text, found := option_value(arguments, &index)
			if !found {
				fail("--seed needs a value")
				return
			}
			value, parsed := strconv.parse_u64_of_base(text, 10)
			if !parsed {
				fail("--seed needs a base-10 integer")
				return
			}
			seed = value
			seed_set = true
		case "--rounds":
			text, found := option_value(arguments, &index)
			if !found {
				fail("--rounds needs a value")
				return
			}
			value, parsed := strconv.parse_int(text, 10)
			if !parsed || value < 1 {
				fail("--rounds needs a positive integer")
				return
			}
			rounds = value
			rounds_set = true
		case:
			fail("unknown option: %s", arguments[index])
			return
		}
		index += 1
	}
	return seed, seed_set, rounds, rounds_set, true
}

fuzz_clock_seed :: proc() -> u64 {
	return u64(time.to_unix_nanoseconds(time.now()))
}

fuzz_reproduce :: proc(seed: u64) -> string {
	return fmt.aprintf("reproduce: task fuzz -- --seed %d", seed)
}

// Runs the fuzz suite. With no --seed, the seed comes from the clock and is
// printed before the suite. A failure prints the command that replays it.
fuzz_command :: proc(arguments: []string) -> int {
	seed, seed_set, rounds, rounds_set, parsed := fuzz_parse(arguments)
	if !parsed {
		return 1
	}
	if !seed_set {
		seed = fuzz_clock_seed()
	}
	fmt.printf("fuzz: seed=%d\n", seed)
	forwarded := make([dynamic]string)
	append(&forwarded, "--package", "fuzz", "--", fmt.aprintf("-define:AWS_FUZZ_SEED=%d", seed))
	if rounds_set {
		append(&forwarded, fmt.aprintf("-define:AWS_FUZZ_ROUNDS=%d", rounds))
	}
	code := test_command(forwarded[:])
	if code != 0 {
		line := fuzz_reproduce(seed)
		fmt.println(line)
		delete(line)
	}
	return code
}

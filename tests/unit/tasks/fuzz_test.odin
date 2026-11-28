package main

import "core:testing"

// Unit tests of cmd/tasks/fuzz.odin: seed and round options, and the replay line.

@(test)
fuzz_options_read_a_seed_and_a_round_count :: proc(t: ^testing.T) {
	seed, seed_set, rounds, rounds_set, ok := fuzz_parse([]string{"--seed", "42", "--rounds", "1000"})
	testing.expect(t, ok && seed_set && rounds_set)
	testing.expect_value(t, seed, 42)
	testing.expect_value(t, rounds, 1000)
	_, seed_set, _, rounds_set, ok = fuzz_parse(nil)
	testing.expect(t, ok && !seed_set && !rounds_set)
}

@(test)
fuzz_options_reject_a_missing_or_unknown_value :: proc(t: ^testing.T) {
	_, _, _, _, ok := fuzz_parse([]string{"--seed"})
	testing.expect(t, !ok)
	_, _, _, _, ok = fuzz_parse([]string{"--rounds", "0"})
	testing.expect(t, !ok)
	_, _, _, _, ok = fuzz_parse([]string{"--seed", "nope"})
	testing.expect(t, !ok)
	_, _, _, _, ok = fuzz_parse([]string{"--verbose"})
	testing.expect(t, !ok)
}

@(test)
fuzz_failure_names_the_replay_command :: proc(t: ^testing.T) {
	line := fuzz_reproduce(99)
	defer delete(line)
	testing.expect_value(t, line, "reproduce: task fuzz -- --seed 99")
}

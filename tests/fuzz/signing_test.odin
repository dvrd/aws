package aws

import "core:fmt"
import "core:strings"
import "core:testing"
import "core:time"

// Fuzzing of request building: any key and configuration yields a well-formed
// request, and key encoding round-trips.
@(test)
fuzz_requests_are_well_formed_for_any_key_and_configuration :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	fuzz := fuzz_open(0x243f6a8885a308d3)
	credentials := AWS_Credentials{"fixture-key", "fixture-secret", "fixture-token"}
	now := time.unix(1369353600, 0)
	built := 0
	rounds := fuzz_rounds(5000)
	for round in 0 ..< rounds {
		// Invalid characters are only offered to one configuration in eight, so
		// that enough requests are still built.
		noisy := fuzz_next(&fuzz) % 8 == 0
		config := S3_Config {
			bucket     = fuzz_text(&fuzz, 12, "abc.-xyz019A_/" if noisy else "abc.-xyz019"),
			region     = fuzz_text(&fuzz, 10, "us-east-1cn.A/" if noisy else "us-east-1cn"),
			path_style = fuzz_next(&fuzz) % 2 == 0,
		}
		if fuzz_next(&fuzz) % 3 == 0 {
			config.endpoint = fmt.tprintf("https://%s", fuzz_text(&fuzz, 14, "store.internal:9000[]"))
		}
		key := fuzz_text(&fuzz, 24, "a b/c+d%?#é\x00\n")
		request, ok := s3_get_request(config, credentials, key, now)
		url, presigned := s3_download_url(config, credentials, key, 60, now)
		fuzz_ok(t, presigned == ok, round, "presign")
		if !ok {
			continue
		}
		built += 1
		fuzz_ok(t, config.bucket != "" && key != "", round, "empty")
		// The accepted-configuration rule, stated independently of s3_config_error.
		fuzz_ok(t, len(config.bucket) >= 3 && len(config.bucket) <= 63, round, config.bucket)
		for character in transmute([]u8)config.bucket {
			valid := (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') ||
				character == '-' || character == '.'
			fuzz_ok(t, valid, round, config.bucket)
		}
		fuzz_ok(t, config.region != "", round, config.region)
		for character in transmute([]u8)config.region {
			valid := (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-'
			fuzz_ok(t, valid, round, config.region)
		}
		for text in ([]string{request.url, url}) {
			fuzz_ok(t, strings.has_prefix(text, "https://"), round, text)
			for character in transmute([]u8)text {
				// Only URL characters reach the wire: the key is percent-encoded.
				fuzz_ok(t, character > 0x20 && character < 0x7f, round, text)
			}
		}
		rest := request.url[len("https://"):]
		slash := strings.index_byte(rest, '/')
		fuzz_ok(t, slash > 0 && !strings.contains_any(rest[slash:], "?#"), round, request.url)
		if round % 256 == 0 {
			free_all(context.temp_allocator)
		}
	}
	fuzz_ok(t, built > 100, rounds, "too few requests were built")
}

@(test)
fuzz_key_encoding_round_trips :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	fuzz := fuzz_open(0x13198a2e03707344)
	rounds := fuzz_rounds(5000)
	for round in 0 ..< rounds {
		key := fuzz_text(&fuzz, 32, "aZ09-_.~/ %+é")
		for keep_slashes in ([]bool{true, false}) {
			encoded := s3_encode(key, keep_slashes)
			decoded := strings.builder_make()
			for index := 0; index < len(encoded); index += 1 {
				character := encoded[index]
				if character == '%' {
					fuzz_ok(t, index + 2 < len(encoded), round, encoded)
					high := strings.index_byte("0123456789ABCDEF", encoded[index + 1])
					low := strings.index_byte("0123456789ABCDEF", encoded[index + 2])
					fuzz_ok(t, high >= 0 && low >= 0, round, encoded)
					strings.write_byte(&decoded, u8(high * 16 + low))
					index += 2
					continue
				}
				unreserved := is_alphanumeric(character) ||
					strings.contains_rune("-_.~", rune(character)) ||
					keep_slashes && character == '/'
				fuzz_ok(t, unreserved, round, encoded)
				strings.write_byte(&decoded, character)
			}
			fuzz_ok(t, strings.to_string(decoded) == key, round, key)
		}
	}
}

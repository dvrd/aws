package aws

import "core:unicode"

@(private)
is_alpha :: proc(c: $T) -> bool where T == u8 || T == rune {
	r := cast(rune)c

	return r >= 0 && r < 128 && unicode.is_alpha(r)
}

@(private)
is_lower :: proc(c: $T) -> bool where T == u8 || T == rune {
	return c >= 'a' && c <= 'z'
}

@(private)
is_digit :: proc(c: $T) -> bool where T == u8 || T == rune {
	r := cast(rune)c

	return r >= 0 && r < 128 && unicode.is_digit(r)
}

@(private)
is_alphanumeric :: proc(c: $T) -> bool where T == u8 || T == rune {
	return is_alpha(c) || is_digit(c)
}

@(private)
text_visible :: proc(text: string) -> bool {
	for index in 0 ..< len(text) {
		if text[index] < 0x21 || text[index] > 0x7e {
			return false
		}
	}
	return true
}

@(private)
text_without_controls :: proc(text: string) -> bool {
	for index in 0 ..< len(text) {
		if text[index] < 0x20 || text[index] == 0x7f {
			return false
		}
	}
	return true
}

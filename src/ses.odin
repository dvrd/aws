package aws

import "core:crypto/hash"
import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:time"

SES_Config :: struct {
	region, sender, recipient: string,
}
SES_Error :: enum {
	None,
	Invalid_Config,
	Invalid_Message,
	Allocation_Failed,
	Unavailable,
	Rejected,
	Invalid_Response,
}

// Longest mailbox ses_config_valid accepts.
SES_ADDRESS_BYTES :: 254

// Longest subject ses_send accepts.
SES_SUBJECT_BYTES :: 200

// Longest text body ses_send accepts.
SES_TEXT_BYTES :: 8192

// How long ses_send waits for an answer.
SES_TIMEOUT_MS :: 15000
#assert(SES_TIMEOUT_MS <= HTTP_TIMEOUT_MAX_MS)

@(private)
SES_Text :: struct {
	Data, Charset: string,
}
@(private)
SES_Message :: struct {
	FromEmailAddress: string,
	Destination:      struct {
		ToAddresses: [1]string,
	},
	Content:          struct {
		Simple: struct {
			Subject: SES_Text,
			Body:    struct {
				Text: SES_Text,
			},
		},
	},
}

ses_config_valid :: proc(config: SES_Config) -> bool {
	if len(config.region) == 0 || len(config.region) > 32 {
		return false
	}

	for ch in config.region {
		if !region_char_valid(ch) {
			return false
		}
	}

	for address in ([]string{config.sender, config.recipient}) {
		if len(address) < 3 ||
		   len(address) > SES_ADDRESS_BYTES ||
		   !strings.contains(address, "@") ||
		   strings.contains_any(address, "\r\n\x00 <>\t") {
			return false
		}
	}

	return true
}

// Blocks up to 15 s. Payload and signature sit in a private arena wiped before
// return; a zero now means time.now().
// SES has no idempotency token, so only Unavailable (no answer) is safe to retry: any other
// answer than 200 is Rejected, throttles included, and a 200 with a lost body is Invalid_Response.
ses_send :: proc(
	config: SES_Config,
	credentials: AWS_Credentials,
	subject, text: string,
	now: time.Time,
	http_execute: HTTP_Execute = http_execute_default,
) -> SES_Error {
	if http_execute == nil || !ses_config_valid(config) || !aws_credentials_valid(credentials) {
		return .Invalid_Config
	}
	if subject == "" ||
	   len(subject) > SES_SUBJECT_BYTES ||
	   len(text) == 0 ||
	   len(text) > SES_TEXT_BYTES ||
	   strings.contains_any(subject, "\r\n\x00") {
		return .Invalid_Message
	}
	temp: Blocking_Temp
	bytes := HTTP_RESPONSE_LIMIT + SES_TEXT_BYTES + SES_SUBJECT_BYTES
	bytes += len(credentials.session_token) + len(credentials.access_key) + 4096
	if !blocking_temp_install(&temp, bytes) {
		return .Allocation_Failed
	}
	defer {
		context.temp_allocator = temp.previous
		blocking_temp_clear(&temp)
	}
	context.temp_allocator = mem.arena_allocator(&temp.arena)
	message: SES_Message
	message.FromEmailAddress = config.sender
	message.Destination.ToAddresses = {config.recipient}
	message.Content.Simple.Subject = {subject, "UTF-8"}
	message.Content.Simple.Body.Text = {text, "UTF-8"}
	payload, error := json.marshal(message, allocator = context.temp_allocator)
	if error != nil {
		return .Allocation_Failed
	}
	host := fmt.tprintf("email.%s.amazonaws.com", config.region)
	path := "/v2/email/outbound-emails"
	// Inlined fmt.tprintf replaces context.temp_allocator. Point it back at the
	// private arena before the stamp, the signed headers, and the response copy.
	context.temp_allocator = mem.arena_allocator(&temp.arena)
	stamp, stamp_ok := s3_timestamp(signing_time(now))
	if !stamp_ok {
		return .Allocation_Failed
	}
	context.temp_allocator = mem.arena_allocator(&temp.arena)
	headers := ses_headers(config.region, credentials, host, stamp, payload)
	if headers == nil {
		return .Allocation_Failed
	}
	url := fmt.tprintf("https://%s%s", host, path)
	context.temp_allocator = mem.arena_allocator(&temp.arena)
	data, result := http_execute(
		{method = .POST, url = url, body = payload, headers = headers, timeout_ms = SES_TIMEOUT_MS},
	)
	// A status means SES answered: only its absence makes a retry safe.
	if result.status == .None {
		return .Unavailable
	}
	if result.status != .OK {
		return .Rejected
	}
	if !result.ok {
		return .Invalid_Response
	}
	response: struct {
		MessageId: string,
	}
	context.temp_allocator = mem.arena_allocator(&temp.arena)
	if json.unmarshal(data, &response, allocator = context.temp_allocator) != nil || response.MessageId == "" {
		return .Invalid_Response
	}
	return .None
}

// The signed headers of one SES send, in the order they are sent:
// Content-Type, x-amz-date, an optional x-amz-security-token and Authorization.
// Values other than the constant Content-Type share one buffer in
// context.temp_allocator; nil when it cannot be had or the stamp is shorter than 8.
ses_headers :: proc(region: string, credentials: AWS_Credentials, host, stamp: string, payload: []u8) -> []HTTP_Header {
	if len(stamp) < 8 {
		return nil
	}
	token := credentials.session_token
	digest: [32]u8
	hash.hash(.SHA256, payload, digest[:])
	payload_hash: [64]u8
	sigv4_hex(digest[:], payload_hash[:])
	signed_headers := [4]Sigv4_Header {
		{"content-type", "application/json"},
		{"host", host},
		{"x-amz-date", stamp},
		{"x-amz-security-token", token},
	}
	signed := "content-type;host;x-amz-date;x-amz-security-token"
	count := 4
	if token == "" {
		signed = signed[:len("content-type;host;x-amz-date")]
		count = 3
	}
	signature: [64]u8
	sigv4_sign(
		credentials.secret_key,
		{
			service = "ses",
			region = region,
			method = .POST,
			path = "/v2/email/outbound-emails",
			headers = signed_headers[:count],
			payload_hash = string(payload_hash[:]),
			stamp = stamp,
		},
		&signature,
	)

	size := len(stamp) + sigv4_authorization_size(credentials.access_key, region, "ses", signed)
	if token != "" {
		size += len(token)
	}
	builder, builder_error := strings.builder_make_len_cap(0, size, context.temp_allocator)
	if builder_error != nil {
		return nil
	}
	headers, headers_error := make([]HTTP_Header, count, context.temp_allocator)
	if headers_error != nil {
		return nil
	}
	// Values are cut from the buffer once it is complete, so growth cannot move them.
	strings.write_string(&builder, stamp)
	date_end := strings.builder_len(builder)
	token_end := date_end
	if token != "" {
		strings.write_string(&builder, token)
		token_end = strings.builder_len(builder)
	}
	sigv4_authorization_write(&builder, credentials.access_key, stamp, region, "ses", signed, &signature)
	// Growth would have moved the buffer; the values below are cut from it.
	assert(strings.builder_len(builder) <= size, "ses_headers wrote more than it reserved")

	text := strings.to_string(builder)
	headers[0] = {name = "Content-Type", value = "application/json"}
	headers[1] = {name = "x-amz-date", value = text[:date_end]}
	next := 2
	if token != "" {
		headers[2] = {name = "x-amz-security-token", value = text[date_end:token_end]}
		next = 3
	}
	headers[next] = {name = "Authorization", value = text[token_end:]}

	return headers
}

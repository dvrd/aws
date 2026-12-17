package aws

import "core:crypto/x509"
import "core:crypto/hash"
import "core:encoding/hex"
import "core:fmt"
import "core:io"
import "core:mem"
import "core:os"
import "core:strings"
import "core:sync"
import "core:time"
import "shared:async"
import "shared:surf"

// Without an endpoint the request goes to https://<bucket>.s3.<region>..., or path style
// when path_style is set or the bucket has a dot, which AWS's wildcard certificate cannot cover.
//
// endpoint replaces the AWS origin: "https://" and a lower-case host with an optional port
// other than 443, signed and sent as written. The bucket goes into its path only with
// path_style. ca_file is a private CA for that endpoint.
S3_Config :: struct {
	bucket, region:    string,
	endpoint, ca_file: string,
	path_style:        bool,
}

AWS_Credentials :: struct {
	access_key, secret_key, session_token: string,
}

// Optional process-wide observer of S3 PUT, DELETE and GET, for metrics. started is the
// tick before sending; ok is false when S3 gave no expected answer (a GET's 404 is ok).
// Requests rejected before sending are not observed. Runs on the requesting thread; must not block.
S3_Observer :: #type proc(started: time.Tick, ok: bool)

@(private)
s3_observer: S3_Observer

// Installs the S3 observer; nil removes it. Install it before requests start.
s3_observer_set :: proc(observer: S3_Observer) {
	sync.atomic_store(&s3_observer, observer)
}

s3_observe :: proc(started: time.Tick, ok: bool) {
	observer := sync.atomic_load(&s3_observer)
	if observer != nil {
		observer(started, ok)
	}
}

// Whether a PUT or DELETE may have changed the object: Not_Sent means it surely
// did not, Response_Received means S3 answered, Unknown means it may have.
S3_Write_Effect :: surf.HTTP_Write_Effect

// The outcome of a PUT or DELETE. status is .None when no answer arrived. Success is
// error == .None. A 2xx whose body could not be read is Unavailable with
// Response_Received: S3 stored the object, and a retry is safe because PUT and
// DELETE are idempotent.
S3_Result :: struct {
	status: async.HTTP_Status,
	error:  S3_Error,
	effect: S3_Write_Effect,
}

load_s3_config :: proc() -> S3_Config {
	config := S3_Config {
		bucket = os.get_env("AWS_S3_BUCKET", context.allocator),
		region = os.get_env("AWS_REGION", context.allocator),
	}

	if config.region == "" {
		config.region = os.get_env("AWS_DEFAULT_REGION", context.allocator)
	}

	return config
}

// Why a configuration cannot sign a request. Not_Configured is an empty bucket:
// S3 is not in use, and the string wrapper reports it as no error.
S3_Config_Error :: enum {
	None,
	Not_Configured,
	Bucket_Or_Region_Missing,
	Invalid_Bucket,
	Invalid_Region,
	Invalid_Endpoint,
}

s3_config_check :: proc(config: S3_Config) -> S3_Config_Error {
	if config.bucket == "" {
		return .Not_Configured
	}
	if len(config.bucket) < 3 || len(config.bucket) > 63 || config.region == "" {
		return .Bucket_Or_Region_Missing
	}
	for ch in config.bucket {
		if !is_lower(ch) && !is_digit(ch) && ch != '-' && ch != '.' {
			return .Invalid_Bucket
		}
	}
	for ch in config.region {
		if !region_char_valid(ch) {
			return .Invalid_Region
		}
	}
	if config.endpoint != "" {
		if !strings.has_prefix(config.endpoint, "https://") ||
		   len(config.endpoint) <= 8 ||
		   !s3_endpoint_authority_valid(config.endpoint[8:]) {
			return .Invalid_Endpoint
		}
	}
	return .None
}

// A host and an optional port, nothing else: no path, query, user or space. The
// host is lower case and the port is not the default, so that the Host a client
// sends cannot differ from the one that was signed.
@(private)
s3_endpoint_authority_valid :: proc(authority: string) -> bool {
	host, port := authority, ""
	if strings.has_prefix(authority, "[") {
		closing := strings.index_byte(authority, ']')
		if closing < 2 {
			return false
		}
		for ch in transmute([]byte)authority[1:closing] {
			if !is_digit(ch) && !(ch >= 'a' && ch <= 'f') && ch != ':' && ch != '.' {
				return false
			}
		}
		host, port = "", authority[closing + 1:]
		if port != "" && port[0] != ':' {
			return false
		}
	} else if colon := strings.index_byte(authority, ':'); colon >= 0 {
		host, port = authority[:colon], authority[colon:]
	}
	if !strings.has_prefix(authority, "[") {
		if host == "" ||
		   len(host) > 253 ||
		   host[0] == '.' ||
		   host[0] == '-' ||
		   strings.contains(host, "..") {
			return false
		}
		for ch in transmute([]byte)host {
			if !is_lower(ch) && !is_digit(ch) && ch != '.' && ch != '-' {
				return false
			}
		}
	}
	if port == "" {
		return true
	}
	number := 0
	if len(port) < 2 || len(port) > 6 || port[1] == '0' {
		return false
	}
	for ch in transmute([]byte)port[1:] {
		if !is_digit(ch) {
			return false
		}
		number = number * 10 + int(ch - '0')
	}
	return number <= 65535 && number != 443
}

@(private)
signing_time :: proc(now: time.Time) -> time.Time {
	if now == (time.Time{}) {
		return time.now()
	}

	return now
}

@(private)
region_char_valid :: proc(ch: rune) -> bool {
	return is_lower(ch) || is_digit(ch) || ch == '-'
}

// Keys are sent as given: "../" reaches S3 literally. Callers validate keys from outside
// input, for example with s3_key_strict.

// The timeout of a PUT or DELETE: 15 s plus 1 s per whole MiB of body, at most
// Surf's 120 s. A file upload gets 120 s.
@(private)
S3_REQUEST_TIMEOUT_MS :: 15000
@(private)
S3_REQUEST_TIMEOUT_MAX_MS :: 120000
#assert(S3_REQUEST_TIMEOUT_MS <= S3_REQUEST_TIMEOUT_MAX_MS)
#assert(S3_REQUEST_TIMEOUT_MAX_MS <= HTTP_TIMEOUT_MAX_MS)

@(private)
s3_request_timeout :: proc(body_size: i64, file: bool) -> i64 {
	if file {
		return S3_REQUEST_TIMEOUT_MAX_MS
	}
	return min(S3_REQUEST_TIMEOUT_MS + (body_size / (1 << 20)) * 1000, S3_REQUEST_TIMEOUT_MAX_MS)
}

// Blocks until S3 answers or 15 s plus 1 s per MiB pass, at most 120 s. On an event loop,
// sign with s3_put_request and send through your own transport. A zero now means time.now().
s3_put :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	key: string,
	body: []byte,
	content_type: string,
	now: time.Time = {},
	http_execute: HTTP_Execute = http_execute_default,
) -> S3_Result {
	return s3_object_request_at(
		config,
		credentials,
		.PUT,
		key,
		body,
		content_type,
		signing_time(now),
		http_execute = http_execute,
	)
}

// The PUT sends this many bytes. Hashing a longer or shorter read would sign a
// body S3 will not receive.
@(private)
s3_file_digest :: proc(file: ^os.File, size: i64) -> (digest: [32]byte, ok: bool) {
	if size < 0 {
		return
	}
	hasher: hash.Context
	hash.init(&hasher, .SHA256)
	buffer: [64 * 1024]byte
	hashed := i64(0)
	for hashed < size {
		want := int(min(size - hashed, i64(len(buffer))))
		n, read_error := os.read(file, buffer[:want])
		if read_error != nil && read_error != io.Error.EOF {
			return
		}
		if n <= 0 || n > want {
			return
		}
		hash.update(&hasher, buffer[:n])
		hashed += i64(n)
		if read_error == io.Error.EOF {
			break
		}
	}
	if hashed != size {
		return
	}
	extra: [1]byte
	n, probe_error := os.read(file, extra[:])
	if probe_error != nil && probe_error != io.Error.EOF || n > 0 {
		return
	}
	hash.final(&hasher, digest[:])
	ok = true
	return
}

// Streams a file through a fixed buffer; an unreadable file is Invalid_Input. Blocks while
// it hashes the file and then up to 120 s, with no request builder: run it on a worker.
s3_put_file :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	key, path, content_type: string,
	now: time.Time = {},
	http_execute: HTTP_Execute = http_execute_default,
) -> S3_Result {
	file, error := os.open(path)
	if error != nil {
		return {error = .Invalid_Input, effect = .Not_Sent}
	}
	defer os.close(file)
	// A device or directory has no fixed body the PUT can send unchanged.
	info, stat_error := os.fstat(file, context.allocator)
	if stat_error != nil {
		return {error = .Invalid_Input, effect = .Not_Sent}
	}
	defer os.file_info_delete(info, context.allocator)
	if info.type != .Regular || info.size < 0 {
		return {error = .Invalid_Input, effect = .Not_Sent}
	}
	digest, hashed := s3_file_digest(file, info.size)
	if !hashed {
		return {error = .Invalid_Input, effect = .Not_Sent}
	}
	if _, seek_error := os.seek(file, 0, .Start); seek_error != nil {
		return {error = .Invalid_Input, effect = .Not_Sent}
	}
	return s3_object_request_at(
		config,
		credentials,
		.PUT,
		key,
		nil,
		content_type,
		signing_time(now),
		file,
		info.size,
		string(hex.encode(digest[:], allocator = context.temp_allocator)),
		http_execute = http_execute,
	)
}

// Private scratch for one blocking send. The arena stays in this struct so
// arena_allocator's pointer remains valid. context is passed by value, so the
// caller assigns temp_allocator after install and restores it before clear.
// clear still restores, zeroes, then deletes.
@(private)
Blocking_Temp :: struct {
	backing:  []byte,
	arena:    mem.Arena,
	previous: mem.Allocator,
}

@(private)
blocking_temp_install :: proc(temp: ^Blocking_Temp, bytes: int) -> bool {
	backing, allocation_error := make([]byte, bytes)
	if allocation_error != nil {
		return false
	}
	mem.arena_init(&temp.arena, backing)
	temp.backing = backing
	temp.previous = context.temp_allocator
	context.temp_allocator = mem.arena_allocator(&temp.arena)
	return true
}

@(private)
blocking_temp_clear :: proc(temp: ^Blocking_Temp) {
	context.temp_allocator = temp.previous
	if temp.backing != nil {
		mem.zero_explicit(raw_data(temp.backing), len(temp.backing))
		delete(temp.backing)
		temp.backing = nil
	}
}

// Blocks until S3 answers or 15 s pass. On an event loop, use s3_delete_request.
s3_delete :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	key: string,
	now: time.Time = {},
	http_execute: HTTP_Execute = http_execute_default,
) -> S3_Result {
	return s3_object_request_at(
		config,
		credentials,
		.DELETE,
		key,
		nil,
		"",
		signing_time(now),
		http_execute = http_execute,
	)
}

@(private)
s3_object_request_at :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	method: async.HTTP_Method,
	key: string,
	body: []byte,
	content_type: string,
	now: time.Time,
	file: ^os.File = nil,
	file_size: i64 = 0,
	file_digest: string = "",
	http_execute: HTTP_Execute = http_execute_default,
) -> S3_Result {
	// A file is signed by the digest of its contents, never as an empty payload.
	if http_execute == nil || file != nil && file_digest == "" {
		return {error = .Invalid_Input, effect = .Not_Sent}
	}
	temp: Blocking_Temp
	bytes := HTTP_RESPONSE_LIMIT
	bytes += len(credentials.session_token)
	bytes += len(credentials.access_key)
	bytes += len(key)
	bytes += len(config.bucket)
	bytes += len(config.region)
	bytes += len(config.endpoint)
	bytes += len(content_type)
	bytes += S3_TIMESTAMP_BYTES_MAX
	bytes += 4096
	if !blocking_temp_install(&temp, bytes) {
		return {error = .Invalid_Input, effect = .Not_Sent}
	}
	defer {
		context.temp_allocator = temp.previous
		blocking_temp_clear(&temp)
	}
	context.temp_allocator = mem.arena_allocator(&temp.arena)
	url, headers, signed := s3_object_sign(
		config,
		credentials,
		method,
		key,
		body,
		content_type,
		now,
		file_digest,
	)
	if !signed {
		return {error = .Invalid_Input, effect = .Not_Sent}
	}
	started := time.tick_now()
	_, result := http_execute(
		{
			method = method,
			url = url,
			body = body,
			headers = headers,
			ca_file = config.ca_file,
			timeout_ms = s3_request_timeout(i64(len(body)), file != nil),
			upload_file = file,
			upload_size = file_size,
		},
	)
	error := s3_status_error(result.status)
	if result.status == .None {
		error = s3_transport_error(result.error)
	} else if error == .None && !result.ok {
		error = .Unavailable
	}
	effect := S3_Write_Effect.Response_Received
	if result.status == .None {
		effect = .Not_Sent if result.error.write_effect == .Not_Sent else .Unknown
	}
	s3_observe(started, error == .None)
	return {status = result.status, error = error, effect = effect}
}

// Validates and signs one object request without sending it. digest is the hex
// SHA-256 of a payload that is not in body; empty means body is hashed here.
@(private)
s3_object_sign :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	method: async.HTTP_Method,
	key: string,
	body: []byte,
	content_type: string,
	now: time.Time,
	digest: string = "",
) -> (
	url: string,
	headers: []HTTP_Header,
	ok: bool,
) {
	if !s3_input_valid(config, credentials, key) || strings.contains_any(content_type, "\r\n\x00") {
		return
	}
	// The empty payload's digest is a constant; any other body is hashed on the stack.
	payload_digest := digest
	digest_hex: [64]u8
	if payload_digest == "" && len(body) == 0 {
		payload_digest = EMPTY_PAYLOAD_SHA256
	} else if payload_digest == "" {
		sum: [32]u8
		hash.hash(.SHA256, body, sum[:])
		sigv4_hex(sum[:], digest_hex[:])
		payload_digest = string(digest_hex[:])
	}
	stamp_buffer: [S3_TIMESTAMP_BYTES_MAX]u8
	stamp := s3_timestamp_write(stamp_buffer[:], now)

	// The url and every header value share one buffer.
	size := s3_location_size(config, key) + s3_object_headers_size(
		config,
		credentials,
		payload_digest,
		stamp,
		content_type,
	)
	builder, builder_error := strings.builder_make_len_cap(0, size, context.temp_allocator)
	if builder_error != nil {
		return
	}
	host_start, path_start := s3_location_write(&builder, config, key)
	path_end := strings.builder_len(builder)
	located := strings.to_string(builder)
	headers = s3_object_headers(
		&builder,
		config,
		credentials,
		method,
		located[host_start:path_start],
		located[path_start:path_end],
		payload_digest,
		stamp,
		content_type,
	) or_return
	// Growth would have moved the buffer under host, path and the header values.
	assert(strings.builder_len(builder) <= size, "s3_object_sign wrote more than it reserved")
	return strings.to_string(builder)[:path_end], headers, true
}

// The checks every signed S3 request makes before anything is built.
@(private)
s3_input_valid :: proc(config: S3_Config, credentials: AWS_Credentials, key: string) -> bool {
	return aws_credentials_valid(credentials) && s3_config_check(config) == .None && key != ""
}

// One signed request for a transport the caller owns; building it does no I/O. headers hold
// what was signed plus Authorization, nothing an HTTP client sets itself: send Host exactly
// as it appears in url.
//
// url and headers borrow context.temp_allocator and body the caller's bytes, so the
// transport must copy them. The signature is bound to its time: rebuild for a late retry.
// The transport supplies the timeout and ca_file's trust, and calls s3_observe if wanted.
S3_Request :: async.HTTP_Request

// Signs an upload of body without sending it. now is the signing time; the zero
// time means time.now(). Nothing is returned when the input is invalid.
s3_put_request :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	key: string,
	body: []byte,
	content_type: string,
	now: time.Time = {},
) -> (
	S3_Request,
	bool,
) {
	return s3_request(config, credentials, .PUT, key, body, content_type, signing_time(now))
}

// Signs a delete without sending it; see s3_put_request.
s3_delete_request :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	key: string,
	now: time.Time = {},
) -> (
	S3_Request,
	bool,
) {
	return s3_request(config, credentials, .DELETE, key, nil, "", signing_time(now))
}

// Signs a download without sending it; see s3_put_request. The transport bounds
// the response body: s3_get's bytes_max does not apply here.
s3_get_request :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	key: string,
	now: time.Time = {},
) -> (
	S3_Request,
	bool,
) {
	return s3_request(config, credentials, .GET, key, nil, "", signing_time(now))
}

// Signs a metadata request (size, type, existence) without sending it; see
// s3_put_request. A HEAD answer has no body, so a failure carries no S3 error code.
s3_head_request :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	key: string,
	now: time.Time = {},
) -> (
	S3_Request,
	bool,
) {
	return s3_request(config, credentials, .HEAD, key, nil, "", signing_time(now))
}

S3_KEY_BYTES_MAX :: 1024 // S3's own limit on a key

// An opt-in check for keys from outside input: 1 to 1024 bytes, no control characters,
// and no empty, "." or ".." segment (so no leading, trailing or doubled slash). The request
// procs do not apply it, because S3 accepts such keys.
s3_key_strict :: proc(key: string) -> bool {
	if key == "" || len(key) > S3_KEY_BYTES_MAX {
		return false
	}
	if !text_without_controls(key) {
		return false
	}
	rest := key
	for segment in strings.split_iterator(&rest, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return key[len(key) - 1] != '/'
}

@(private)
s3_request :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	method: async.HTTP_Method,
	key: string,
	body: []byte,
	content_type: string,
	now: time.Time,
) -> (
	request: S3_Request,
	ok: bool,
) {
	url, headers := s3_object_sign(
		config,
		credentials,
		method,
		key,
		body,
		content_type,
		now,
	) or_return
	return {method = method, url = url, headers = headers, body = body}, true
}

// The signed headers of one object request, in the order they are sent:
// x-amz-content-sha256, x-amz-date, an optional Content-Type, an optional
// x-amz-security-token and Authorization. Content-Type is sent but not signed.
// Names are constants. Values are written into builder after the request is
// signed, so host and path may point into builder; the values are cut from it
// once it is complete.
@(private)
s3_object_headers :: proc(
	builder: ^strings.Builder,
	config: S3_Config,
	credentials: AWS_Credentials,
	method: async.HTTP_Method,
	host, path, digest, stamp, content_type: string,
) -> (
	headers: []HTTP_Header,
	ok: bool,
) {
	token := credentials.session_token
	signed_headers := [4]Sigv4_Header {
		{"host", host},
		{"x-amz-content-sha256", digest},
		{"x-amz-date", stamp},
		{"x-amz-security-token", token},
	}
	signed := "host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
	signed_count := 4
	if token == "" {
		signed = signed[:len("host;x-amz-content-sha256;x-amz-date")]
		signed_count = 3
	}
	signature: [64]u8
	sigv4_sign(
		credentials.secret_key,
		{
			service = "s3",
			region = config.region,
			method = method,
			path = path,
			headers = signed_headers[:signed_count],
			payload_hash = digest,
			stamp = stamp,
		},
		&signature,
	)

	count := 3 + int(content_type != "") + int(token != "")
	allocated, allocation_error := make([]HTTP_Header, count, context.temp_allocator)
	if allocation_error != nil {
		return
	}
	headers = allocated
	// starts[i] and ends[i] bound value i in builder. Names stay constants.
	names: [5]string
	starts, ends: [5]int
	line := 0
	write_value :: proc(
		builder: ^strings.Builder,
		names: ^[5]string,
		starts, ends: ^[5]int,
		line: ^int,
		name, value: string,
	) {
		names[line^] = name
		starts[line^] = strings.builder_len(builder^)
		strings.write_string(builder, value)
		ends[line^] = strings.builder_len(builder^)
		line^ += 1
	}
	write_value(builder, &names, &starts, &ends, &line, "x-amz-content-sha256", digest)
	write_value(builder, &names, &starts, &ends, &line, "x-amz-date", stamp)
	if content_type != "" {
		write_value(builder, &names, &starts, &ends, &line, "Content-Type", content_type)
	}
	if token != "" {
		write_value(builder, &names, &starts, &ends, &line, "x-amz-security-token", token)
	}
	names[line] = "Authorization"
	starts[line] = strings.builder_len(builder^)
	sigv4_authorization_write(builder, credentials.access_key, stamp, config.region, "s3", signed, &signature)
	ends[line] = strings.builder_len(builder^)

	text := strings.to_string(builder^)
	for i in 0 ..< count {
		headers[i] = {name = names[i], value = text[starts[i]:ends[i]]}
	}
	return headers, true
}

// The bytes s3_object_headers writes into its builder, at most.
@(private)
s3_object_headers_size :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	digest, stamp, content_type: string,
) -> int {
	size := len(digest) + len(stamp) + len(content_type) + len(credentials.session_token)
	signed := "host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
	return size + sigv4_authorization_size(credentials.access_key, config.region, "s3", signed)
}

// A presigned GET for another client to fetch directly; no I/O. The URL is a bearer
// credential: never log or persist it. It dies with the credentials that signed it.
s3_download_url :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	key: string,
	expires_seconds := 300,
	now: time.Time = {},
) -> (
	url: string,
	ok: bool,
) {
	if !s3_input_valid(config, credentials, key) || expires_seconds < 1 || expires_seconds > 604800 {
		return
	}
	stamp_buffer: [S3_TIMESTAMP_BYTES_MAX]u8
	stamp := s3_timestamp_write(stamp_buffer[:], signing_time(now))
	token := credentials.session_token

	// The url is built once: origin, path, the query that is signed, then the
	// signature. Every encoded byte takes at most three.
	size := s3_location_size(config, key) + 1
	size += len("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=")
	size += 3 * (len(credentials.access_key) + 1 + sigv4_scope_size(config.region, "s3"))
	size += len("&X-Amz-Date=") + len(stamp) + len("&X-Amz-Expires=") + 20
	size += len("&X-Amz-Security-Token=") + 3 * len(token) + len("&X-Amz-SignedHeaders=host")
	size += len("&X-Amz-Signature=") + 64
	builder, builder_error := strings.builder_make_len_cap(0, size, context.temp_allocator)
	if builder_error != nil {
		return
	}
	host_start, path_start := s3_location_write(&builder, config, key)
	path_end := strings.builder_len(builder)
	strings.write_byte(&builder, '?')
	query_start := strings.builder_len(builder)
	strings.write_string(&builder, "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=")
	// Encoding is per byte, so the credential is encoded piece by piece.
	for piece in ([]string{credentials.access_key, "/", stamp[:8], "/", config.region, "/s3/aws4_request"}) {
		s3_encode_write(&builder, piece)
	}
	strings.write_string(&builder, "&X-Amz-Date=")
	strings.write_string(&builder, stamp)
	strings.write_string(&builder, "&X-Amz-Expires=")
	strings.write_int(&builder, expires_seconds)
	if token != "" {
		strings.write_string(&builder, "&X-Amz-Security-Token=")
		s3_encode_write(&builder, token)
	}
	strings.write_string(&builder, "&X-Amz-SignedHeaders=host")

	text := strings.to_string(builder)
	signed_headers := [1]Sigv4_Header{{"host", text[host_start:path_start]}}
	signature: [64]u8
	sigv4_sign(
		credentials.secret_key,
		{
			service = "s3",
			region = config.region,
			method = .GET,
			path = text[path_start:path_end],
			query = text[query_start:],
			headers = signed_headers[:],
			payload_hash = "UNSIGNED-PAYLOAD",
			stamp = stamp,
		},
		&signature,
	)
	strings.write_string(&builder, "&X-Amz-Signature=")
	strings.write_bytes(&builder, signature[:])
	// Growth would have moved the buffer under the host, path and query that were signed.
	assert(strings.builder_len(builder) <= size, "s3_download_url wrote more than it reserved")
	return strings.to_string(builder), true
}

// Writes the origin and then the encoded path of key into builder, which together
// are the request URL. host_start and path_start are offsets into builder.
@(private)
s3_location_write :: proc(
	builder: ^strings.Builder,
	config: S3_Config,
	key: string,
) -> (
	host_start, path_start: int,
) {
	// A dotted bucket forces path style on AWS only; an endpoint is used as given.
	path_style := config.path_style || config.endpoint == "" && strings.contains(config.bucket, ".")
	host_start = strings.builder_len(builder^) + len("https://")
	if config.endpoint != "" {
		strings.write_string(builder, config.endpoint)
	} else {
		strings.write_string(builder, "https://")
		if !path_style {
			strings.write_string(builder, config.bucket)
			strings.write_byte(builder, '.')
		}
		strings.write_string(builder, "s3.")
		strings.write_string(builder, config.region)
		strings.write_byte(builder, '.')
		strings.write_string(builder, "amazonaws.com.cn" if strings.has_prefix(config.region, "cn-") else "amazonaws.com")
	}

	path_start = strings.builder_len(builder^)
	strings.write_byte(builder, '/')
	if path_style {
		strings.write_string(builder, config.bucket)
		strings.write_byte(builder, '/')
	}
	s3_encode_write(builder, key, true)
	return
}

// The bytes s3_location_write writes, at most.
@(private)
s3_location_size :: proc(config: S3_Config, key: string) -> int {
	origin := len(config.endpoint) + len("https://") + len(config.bucket) + len(".s3.") + len(config.region) + len(".amazonaws.com.cn")
	return origin + 2 + len(config.bucket) + 3 * len(key)
}

s3_encode :: proc(text: string, keep_slashes := false) -> string {
	builder := strings.builder_make(allocator = context.temp_allocator)
	s3_encode_write(&builder, text, keep_slashes)
	return strings.to_string(builder)
}

// Writes text into builder percent-encoded as SigV4 requires: unreserved bytes as
// they are, a slash too when keep_slashes is set, and every other byte as %XX.
@(private)
s3_encode_write :: proc(builder: ^strings.Builder, text: string, keep_slashes := false) {
	for ch in transmute([]byte)text {
		if is_alphanumeric(ch) ||
		   ch == '-' ||
		   ch == '_' ||
		   ch == '.' ||
		   ch == '~' ||
		   keep_slashes && ch == '/' {
			strings.write_byte(builder, ch)
		} else {
			digits := "0123456789ABCDEF"
			strings.write_byte(builder, '%')
			strings.write_byte(builder, digits[ch >> 4])
			strings.write_byte(builder, digits[ch & 15])
		}
	}
}

@(private)
s3_timestamp :: proc(now: time.Time) -> (stamp: string, ok: bool) {
	buffer: [S3_TIMESTAMP_BYTES_MAX]u8
	cloned, clone_error := strings.clone(s3_timestamp_write(buffer[:], now), context.temp_allocator)
	if clone_error != nil {
		return "", false
	}
	return cloned, true
}

// A stamp is 16 bytes for years 1000 to 9999; the bound leaves room for others.
@(private)
S3_TIMESTAMP_BYTES_MAX :: 32

// Formats now as YYYYMMDDTHHMMSSZ into buffer and returns that part of it.
@(private)
s3_timestamp_write :: proc(buffer: []u8, now: time.Time) -> string {
	year, month, day := time.date(now)
	hour, minute, second := time.clock(now)

	return fmt.bprintf(buffer, "%04d%02d%02dT%02d%02d%02dZ", year, int(month), day, hour, minute, second)
}

S3_GET_BYTES_MAX :: 64 * 1024 * 1024 // Surf's response body ceiling
S3_GET_TIMEOUT_MS :: 120000
#assert(S3_GET_TIMEOUT_MS <= HTTP_TIMEOUT_MAX_MS)

// The outcome of an S3 request. Async callers classify their own responses with
// s3_status_error.
S3_Error :: enum u8 {
	None,
	// bad config/credentials/key/bound, an unreadable local file, or a request the
	// transport refused before sending; nothing was sent
	Invalid_Input,
	Not_Found, // 404: no object under the key (or no such bucket)
	Too_Large, // a 2xx object is above bytes_max; no bytes are returned
	// nonretryable status, including redirects and other 4xx, or a server
	// certificate or redirect the client refuses
	Rejected,
	Unavailable, // no answer, a timeout, 408/429/5xx: retry later
}

// The error for an HTTP status S3 answered with; .None means no answer arrived.
s3_status_error :: proc(status: async.HTTP_Status) -> S3_Error {
	#partial switch status {
	case .None, .Request_Timeout, .Too_Many_Requests:
		return .Unavailable
	case .Not_Found:
		return .Not_Found
	}
	if http_status_ok(status) {
		return .None
	}
	if int(status) >= 500 {
		return .Unavailable
	}
	return .Rejected
}

// The error for a request that got no usable HTTP answer. A failure that a
// second try cannot change is Invalid_Input or Rejected; any other is Unavailable.
@(private)
s3_transport_error :: proc(failure: surf.HTTP_Error) -> S3_Error {
	if reason, is_request := failure.cause.(surf.Request_Error); is_request {
		return .Unavailable if reason == .Unsupported_Content_Encoding else .Rejected
	}
	#partial switch cause in surf.error_cause(failure) {
	case async.HTTP_Error:
		return s3_http_error(cause)
	case async.General_Error:
		if cause == .Invalid_Config || cause == .Policy_Refused {
			return .Invalid_Input
		}
	case async.TLS_General_Error:
		#partial switch cause {
		case .Invalid_SNI_Hostname, .Invalid_Input, .Invalid_Config, .Invalid_Trust_Roots:
			return .Invalid_Input
		}
	case async.Certificate_Error:
		return .Invalid_Input
	case async.TLS_Protocol_Error:
		#partial switch cause {
		case .Bad_Certificate,
		     .Unsupported_Certificate,
		     .Certificate_Revoked,
		     .Certificate_Expired,
		     .Certificate_Unknown,
		     .Unknown_Ca,
		     .Protocol_Version,
		     .Insufficient_Security:
			return .Rejected
		}
	case x509.Error:
		return .Rejected
	}
	return .Unavailable
}

// The switch is complete on purpose: a new async error fails to compile until
// it is classified.
@(private)
s3_http_error :: proc(error: async.HTTP_Error) -> S3_Error {
	switch error {
	case .Invalid_URL, .Insecure_URL, .Invalid_Config, .Invalid_Method, .Invalid_Header, .Reserved_Header:
		return .Invalid_Input
	case .Body_Oversized:
		return .Too_Large
	case .None,
	     .Header_Incomplete,
	     .Header_Oversized,
	     .Header_Limit,
	     .Invalid_Status,
	     .Conflicting_Framing,
	     .Unsupported_Transfer_Encoding,
	     .Invalid_Content_Length,
	     .Invalid_Chunk,
	     .Invalid_Trailer,
	     .Unexpected_EOF,
	     .No_Progress,
	     .Destination_Undersized,
	     .Overlapping_Buffers,
	     .IO_Failed,
	     .Deadline_Failed,
	     .Too_Many_Informational,
	     .Content_Decoding_Failed:
		return .Unavailable
	}
	return .Unavailable
}

// Downloads one object of at most bytes_max (<= S3_GET_BYTES_MAX) bytes into allocator,
// owned by the caller; nothing on error. Blocks up to 120 s; on an event loop use s3_get_request.
// ca_file is sent on the same HTTP_Execute seam as PUT and DELETE.
s3_get :: proc(
	config: S3_Config,
	credentials: AWS_Credentials,
	key: string,
	bytes_max: int,
	now: time.Time = {},
	allocator := context.allocator,
	http_execute: HTTP_Execute = http_execute_default,
) -> (
	[]u8,
	S3_Error,
) {
	if http_execute == nil ||
	   !s3_input_valid(config, credentials, key) ||
	   bytes_max < 0 ||
	   bytes_max > S3_GET_BYTES_MAX {
		return nil, .Invalid_Input
	}
	temp: Blocking_Temp
	bytes := len(credentials.session_token)
	bytes += len(credentials.access_key)
	bytes += len(key)
	bytes += len(config.bucket)
	bytes += len(config.region)
	bytes += len(config.endpoint)
	bytes += S3_TIMESTAMP_BYTES_MAX
	bytes += 4096
	if !blocking_temp_install(&temp, bytes) {
		return nil, .Invalid_Input
	}
	defer {
		context.temp_allocator = temp.previous
		blocking_temp_clear(&temp)
	}
	context.temp_allocator = mem.arena_allocator(&temp.arena)
	url, headers, signed := s3_object_sign(
		config,
		credentials,
		.GET,
		key,
		nil,
		"",
		signing_time(now),
		EMPTY_PAYLOAD_SHA256,
	)
	if !signed {
		return nil, .Invalid_Input
	}
	started := time.tick_now()
	body, result := http_execute(
		{
			method = .GET,
			url = url,
			headers = headers,
			ca_file = config.ca_file,
			timeout_ms = S3_GET_TIMEOUT_MS,
			// Zero means the adapter's own limit. The length check below still
			// enforces a zero bytes_max.
			response_bytes_max = bytes_max,
			response_allocator = allocator,
		},
	)
	// A status that is not 2xx decides the outcome, even when its body was cut
	// short for exceeding bytes_max: error answers are small XML documents that
	// a tight bound can still exceed. Body_Oversized on a 2xx is Too_Large.
	error := s3_status_error(result.status)
	if result.status == .None {
		error = s3_transport_error(result.error)
	} else if error == .None && surf.error_cause(result.error) == async.HTTP_Error.Body_Oversized {
		error = .Too_Large
	} else if error == .None && !result.ok {
		error = .Unavailable
	}
	s3_observe(started, error == .None || error == .Not_Found)
	if error == .None && len(body) > bytes_max {
		error = .Too_Large
	}
	if error != .None {
		if body != nil {
			delete(body, allocator)
		}

		return nil, error
	}
	return body, .None
}

// A request header. The same name and value HTTP_Header carries.
S3_Header :: HTTP_Header

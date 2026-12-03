package aws

import "core:mem"
import "core:os"
import "core:strings"
import "core:time"
import "shared:async"
import "shared:surf"

// Optional per-operation seam for isolated providers and offline tests. Defaults
// use Surf; implementations must preserve its bounded response/trust contract.
HTTP_Execute :: proc(request: HTTP_Request) -> ([]u8, HTTP_Result)

// A request header. An empty value is sent.
HTTP_Header :: struct {
	name, value: string,
}

// One buffered request. Optional upload_file streams upload_size bytes instead of body.
// response_bytes_max of 0 means HTTP_RESPONSE_LIMIT. A zero response_allocator
// copies the body into context.temp_allocator; a set allocator owns it.
HTTP_Request :: struct {
	method, url:         string,
	body:                []u8,
	headers:             []HTTP_Header,
	ca_file:             string,
	allow_http:          bool,
	timeout_ms:          i64,
	upload_file:         ^os.File,
	upload_size:         i64,
	response_bytes_max:  int,
	response_allocator:  mem.Allocator,
}

// A complete HTTP response can be non-2xx without a transport failure.
HTTP_Result :: struct {
	status:       int,
	ok:           bool,
	transport_ok: bool,
	error:        surf.HTTP_Error,
}

// The largest response body http_execute_default returns.
HTTP_RESPONSE_LIMIT :: 64 * 1024
// The longest timeout an HTTP_Request may ask for.
@(private)
HTTP_TIMEOUT_MAX_MS :: 120000

// Default HTTP_Execute, over surf.execute. No redirects or proxies. The response
// body is at most response_bytes_max bytes, or HTTP_RESPONSE_LIMIT when that is 0.
// A set response_allocator owns the body; otherwise it is copied into context.temp_allocator.
http_execute_default :: proc(request: HTTP_Request) -> ([]u8, HTTP_Result) {
	if failure := http_request_validate(request); failure.kind != .None {
		return nil, {error = failure}
	}
	target := request.url
	// A fragment never goes on the wire.
	if hash := strings.index_byte(target, '#'); hash >= 0 {
		target = target[:hash]
	}
	parsed, parse_error := async.http_url_parse(target)
	if parse_error != nil {
		return nil, {error = http_url_refused(parse_error)}
	}
	method, known := http_method(request.method)
	if !known {
		return nil, {error = http_refused(.Invalid_Method)}
	}
	fields, wire_error := http_headers_wire(request.headers)
	if wire_error.kind != .None {
		return nil, {error = wire_error}
	}
	// Only PUT and POST carry the body, and an upload file replaces it.
	payload := request.body
	if request.upload_file != nil || (method != .PUT && method != .POST) {
		payload = nil
	}
	config := http_execute_config(request, parsed.secure)
	// Kept until this procedure returns.
	roots: ^surf.Trust_Roots
	defer if roots != nil {
		surf.trust_roots_destroy(roots)
		free(roots)
	}
	if request.ca_file != "" {
		allocated, roots_error := new(surf.Trust_Roots)
		if roots_error != nil {
			return nil, {error = http_allocation_error(roots_error)}
		}
		roots = allocated
		if surf.trust_roots_load_file(roots, request.ca_file) != .None {
			return nil, {error = {kind = .TLS_Failed, phase = .TLS, write_effect = .Not_Sent}}
		}
		config.tls.roots = roots
	}
	call := surf.Request {
		method  = method,
		url     = target,
		headers = fields,
		body    = payload,
	}
	response: surf.Response
	error: surf.HTTP_Error
	owned := request.response_allocator.procedure != nil
	if request.upload_file != nil {
		source := surf.Upload_Source {
			stream         = os.to_stream(request.upload_file),
			content_length = request.upload_size,
		}
		if owned {
			response, error = surf.execute_upload(call, source, config, request.response_allocator)
		} else {
			response, error = surf.execute_upload(call, source, config)
		}
	} else if owned {
		response, error = surf.execute(call, config, request.response_allocator)
	} else {
		response, error = surf.execute(call, config)
	}
	defer surf.response_destroy(&response)
	if error.kind != .None {
		return nil, {status = error.status, error = error}
	}
	result := HTTP_Result {
		status       = response.status,
		ok           = response.status >= 200 && response.status < 300,
		transport_ok = true,
	}
	if owned {
		data, taken_ok := s3_get_body_take(&response, request.response_allocator)
		if !taken_ok {
			result.ok, result.transport_ok = false, false
			result.error = {
				kind         = .Allocation_Failed,
				phase        = .Read,
				status       = result.status,
				write_effect = .Response_Received,
			}
			return nil, result
		}
		return data, result
	}
	data, copy_error := make([]u8, len(response.body), context.temp_allocator)
	if copy_error != nil {
		result.ok, result.transport_ok = false, false
		result.error = {
			kind         = .Allocation_Failed,
			phase        = .Read,
			allocation   = copy_error,
			status       = result.status,
			write_effect = .Response_Received,
		}
		return nil, result
	}
	copy(data, response.body)
	return data, result
}

// The Surf config for one request. Nil roots trust the platform's roots; a ca_file
// replaces them after this returns. max_redirects stays 0 and HTTP/3 stays off.
@(private)
http_execute_config :: proc(request: HTTP_Request, secure: bool) -> surf.Config {
	timeout := time.Duration(request.timeout_ms) * time.Millisecond
	bound := request.response_bytes_max
	if bound == 0 {
		bound = HTTP_RESPONSE_LIMIT
	}
	return {
		timeout       = timeout,
		setup_timeout = min(timeout, 5 * time.Second),
		allow_http    = !secure,
		max_body_size = bound,
	}
}

// Gives the caller a body to free with delete(body, allocator). A taken body is
// returned as is when its storage is that slice and this allocator owns it. Spare
// capacity, another owner, or a view Surf will not take is copied, and a taken
// chunk that is not returned is released. response must still be destroyed; ok is
// false when the copy fails.
@(private)
s3_get_body_take :: proc(response: ^surf.Response, allocator: mem.Allocator) -> (body: []u8, ok: bool) {
	if len(response.body) > 0 {
		chunk, take_error := surf.response_take_body(response)
		if take_error.kind == .None {
			owned := chunk._owned
			same_owner :=
				owned.release == nil &&
				owned.allocator.procedure != nil &&
				owned.allocator.procedure == allocator.procedure
			exact :=
				same_owner &&
				len(owned.storage) == len(chunk.data) &&
				raw_data(owned.storage) == raw_data(chunk.data)
			if exact {
				return chunk.data, true
			}
			copied, allocation_error := make([]u8, len(chunk.data), allocator)
			if allocation_error != nil {
				surf.body_chunk_release(&chunk)
				return nil, false
			}
			copy(copied, chunk.data)
			surf.body_chunk_release(&chunk)
			return copied, true
		}
	}
	copied, allocation_error := make([]u8, len(response.body), allocator)
	if allocation_error != nil {
		return nil, false
	}
	copy(copied, response.body)
	return copied, true
}

// The checks made before anything else: URL and scheme, method token, timeout,
// upload size and response bound, and header names and values free of CR, LF and NUL.
@(private)
http_request_validate :: proc(request: HTTP_Request) -> surf.HTTP_Error {
	parsed, parse_error := async.http_url_parse(request.url)
	if parse_error != nil {
		return http_url_refused(parse_error)
	}
	if !request.allow_http && !parsed.secure {
		return http_refused(.Insecure_URL)
	}
	if !async.http_header_name_valid(request.method) {
		return http_refused(.Invalid_Method)
	}
	if request.timeout_ms <= 0 || request.timeout_ms > HTTP_TIMEOUT_MAX_MS || request.upload_size < 0 {
		return http_refused(.Invalid_Config)
	}
	if request.response_bytes_max < 0 || request.response_bytes_max > S3_GET_BYTES_MAX {
		return http_refused(.Invalid_Config)
	}
	for header in request.headers {
		if strings.contains_any(header.name, "\r\n\x00") || strings.contains_any(header.value, "\r\n\x00") {
			return http_refused(.Invalid_Header)
		}
	}
	return {}
}

// Copies headers into surf's type after the name and value checks. An empty
// value is kept, and a value that passes is copied unchanged.
@(private)
http_headers_wire :: proc(headers: []HTTP_Header) -> (fields: []surf.Header, error: surf.HTTP_Error) {
	allocated, allocation := make([]surf.Header, len(headers), context.temp_allocator)
	if allocation != nil {
		return nil, http_allocation_error(allocation)
	}
	fields = allocated
	for header, i in headers {
		if !async.http_header_name_valid(header.name) || !async.http_header_value_valid(header.value) {
			return nil, http_refused(.Invalid_Header)
		}
		fields[i] = {name = header.name, value = header.value}
	}
	return fields, {}
}

@(private)
http_refused :: proc(kind: surf.HTTP_Error_Kind) -> surf.HTTP_Error {
	return {kind = kind, phase = .Configuration, write_effect = .Not_Sent}
}

// http_url_parse returns a union: an HTTP cause surf already classifies, or an
// allocator error. Anything else is refused as an invalid URL.
@(private)
http_url_refused :: proc(error: async.HTTP_Parse_Error) -> surf.HTTP_Error {
	if kind, is_http := error.(async.HTTP_Error); is_http {
		return http_refused(surf.http_error_kind(kind))
	}
	if allocation, is_allocation := error.(mem.Allocator_Error); is_allocation {
		return http_allocation_error(allocation)
	}
	return http_refused(.Invalid_URL)
}

@(private)
http_allocation_error :: proc(error: mem.Allocator_Error) -> surf.HTTP_Error {
	return {kind = .Allocation_Failed, phase = .Configuration, write_effect = .Not_Sent, allocation = error}
}

@(private)
http_method :: proc(method: string) -> (surf.Method, bool) {
	switch method {
	case "GET":
		return .GET, true
	case "POST":
		return .POST, true
	case "PATCH":
		return .PATCH, true
	case "HEAD":
		return .HEAD, true
	case "PUT":
		return .PUT, true
	case "DELETE":
		return .DELETE, true
	case "OPTIONS":
		return .OPTIONS, true
	}
	return {}, false
}

package aws

import network_client "shared:surf"
import "core:testing"
import "shared:async"

// Unit tests of src/http.odin: the default executor and header fields.

// Requests http_execute_default refuses before anything is dialed.
@(test)
http_execute_default_refuses_before_dialing :: proc(t: ^testing.T) {
	cases := []struct {
		request: HTTP_Request,
		cause:   async.HTTP_Error,
	} {
		{{method = .GET, url = "http://127.0.0.1:9/", timeout_ms = 1000}, .Insecure_URL},
		{{method = .GET, url = "ftp://127.0.0.1/", timeout_ms = 1000}, .Invalid_URL},
		{{method = .CONNECT, url = "https://127.0.0.1:9/", timeout_ms = 1000}, .Invalid_Method},
		{{method = .TRACE, url = "https://127.0.0.1:9/", timeout_ms = 1000}, .Invalid_Method},
		{{method = .Unknown, url = "https://127.0.0.1:9/", timeout_ms = 1000}, .Invalid_Method},
		{{method = .GET, url = "https://127.0.0.1:9/", timeout_ms = 0}, .Invalid_Config},
		{{method = .GET, url = "https://127.0.0.1:9/", timeout_ms = 120001}, .Invalid_Config},
		{{method = .PUT, url = "https://127.0.0.1:9/", timeout_ms = 1000, upload_size = -1}, .Invalid_Config},
		{
			{method = .PUT, url = "https://127.0.0.1:9/", timeout_ms = 1000, trailers = {{name = "X-A", value = "1"}}},
			.Invalid_Trailer,
		},
		{{method = .GET, url = "https://127.0.0.1:9/", timeout_ms = 1000, headers = {{name = "X-A", value = "1\r\n"}}}, .Invalid_Header},
		{{method = .GET, url = "https://127.0.0.1:9/", timeout_ms = 1000, headers = {{name = "X A", value = "1"}}}, .Invalid_Header},
	}

	for c in cases {
		data, result := http_execute_default(c.request)
		testing.expect(t, data == nil)
		testing.expect(t, network_client.error_cause(result.error) == c.cause)
		testing.expect_value(t, result.error.phase, network_client.HTTP_Phase.Configuration)
		testing.expect_value(t, result.error.write_effect, network_client.HTTP_Write_Effect.Not_Sent)
		testing.expect(t, !result.ok && !result.transport_ok && result.status == .None)
	}

	_, missing := http_execute_default(
		{method = .GET, url = "https://127.0.0.1:9/", timeout_ms = 1000, ca_file = "/nonexistent/aws-ca.pem"},
	)
	testing.expect(
		t,
		network_client.error_cause(missing.error) == async.TLS_General_Error.Invalid_Trust_Roots,
	)
	testing.expect_value(t, missing.error.phase, network_client.HTTP_Phase.TLS)
	testing.expect_value(t, missing.error.write_effect, network_client.HTTP_Write_Effect.Not_Sent)
}

// A colon, surrounding spaces and an empty value are valid, and a line break is not.
@(test)
http_header_values_are_accepted_as_given :: proc(t: ^testing.T) {
	headers := []HTTP_Header {
		{name = "X-Trace", value = "a:b:c"},
		{name = "X-Pad", value = "  a b \t"},
		{name = "X-Empty", value = ""},
	}
	testing.expect(t, http_headers_validate(headers).cause == nil)
	headers[2].value = "a\nb"
	testing.expect(
		t,
		network_client.error_cause(http_headers_validate(headers)) == async.HTTP_Error.Invalid_Header,
	)
}

@(test)
http_requests_allow_the_methods_aws_answers :: proc(t: ^testing.T) {
	for method in async.HTTP_Method {
		request := HTTP_Request {
			method     = method,
			url        = "https://127.0.0.1:9/",
			timeout_ms = 1000,
		}
		refused := network_client.error_cause(http_request_validate(request)) == async.HTTP_Error.Invalid_Method
		allowed := bit_set[async.HTTP_Method]{.GET, .HEAD, .PUT, .POST, .PATCH, .DELETE, .OPTIONS}
		testing.expect_value(t, refused, method not_in allowed)
	}
}

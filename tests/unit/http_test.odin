package aws

import network_client "shared:surf"
import "core:testing"

// Unit tests of src/http.odin: the default executor and header fields.

// Requests http_execute_default refuses before anything is dialed.
@(test)
http_execute_default_refuses_before_dialing :: proc(t: ^testing.T) {
	cases := []struct {
		request: HTTP_Request,
		kind:    network_client.HTTP_Error_Kind,
	} {
		{{method = "GET", url = "http://127.0.0.1:9/", timeout_ms = 1000}, .Insecure_URL},
		{{method = "GET", url = "ftp://127.0.0.1/", timeout_ms = 1000}, .Invalid_URL},
		{{method = "G ET", url = "https://127.0.0.1:9/", timeout_ms = 1000}, .Invalid_Method},
		{{method = "BREW", url = "https://127.0.0.1:9/", timeout_ms = 1000}, .Invalid_Method},
		{{method = "GET", url = "https://127.0.0.1:9/", timeout_ms = 0}, .Invalid_Config},
		{{method = "GET", url = "https://127.0.0.1:9/", timeout_ms = 120001}, .Invalid_Config},
		{{method = "PUT", url = "https://127.0.0.1:9/", timeout_ms = 1000, upload_size = -1}, .Invalid_Config},
		{{method = "GET", url = "https://127.0.0.1:9/", timeout_ms = 1000, headers = {{name = "X-A", value = "1\r\n"}}}, .Invalid_Header},
		{{method = "GET", url = "https://127.0.0.1:9/", timeout_ms = 1000, headers = {{name = "X A", value = "1"}}}, .Invalid_Header},
	}

	for c in cases {
		data, result := http_execute_default(c.request)
		testing.expect(t, data == nil)
		testing.expect_value(t, result.error.kind, c.kind)
		testing.expect_value(t, result.error.phase, network_client.HTTP_Phase.Configuration)
		testing.expect_value(t, result.error.write_effect, network_client.HTTP_Write_Effect.Not_Sent)
		testing.expect(t, !result.ok && !result.transport_ok && result.status == 0)
	}

	_, missing := http_execute_default(
		{method = "GET", url = "https://127.0.0.1:9/", timeout_ms = 1000, ca_file = "/nonexistent/aws-ca.pem"},
	)
	testing.expect_value(t, missing.error.kind, network_client.HTTP_Error_Kind.TLS_Failed)
	testing.expect_value(t, missing.error.phase, network_client.HTTP_Phase.TLS)
	testing.expect_value(t, missing.error.write_effect, network_client.HTTP_Write_Effect.Not_Sent)
}

// A colon, surrounding spaces and an empty value reach the transport unchanged.
// An empty value used to be suppressed.
@(test)
http_header_values_reach_the_transport_unchanged :: proc(t: ^testing.T) {
	headers := []HTTP_Header {
		{name = "X-Trace", value = "a:b:c"},
		{name = "X-Pad", value = "  a b \t"},
		{name = "X-Empty", value = ""},
	}
	fields, error := http_headers_wire(headers)
	testing.expect(t, error.kind == .None)
	testing.expect_value(t, len(fields), 3)
	for header, i in headers {
		testing.expect_value(t, fields[i].name, header.name)
		testing.expect_value(t, fields[i].value, header.value)
	}
}

@(test)
http_methods_are_the_seven_tokens :: proc(t: ^testing.T) {
	for token in ([]string{"GET", "POST", "PATCH", "HEAD", "PUT", "DELETE", "OPTIONS"}) {
		_, known := http_method(token)
		testing.expect(t, known, token)
	}

	_, known := http_method("get")
	testing.expect(t, !known, "methods are case-sensitive")
}

package main

import "core:encoding/json"
import "core:fmt"
import "core:os"
import "core:strings"

main :: proc() {
	assert(len(os.args) == 2 && strings.has_prefix(os.args[1], "https://127.0.0.1:"))
	capture: S3_Read_Observation
	context.user_ptr = &capture
	// The same production executor s3_get uses, against a peer that closes during TLS.
	body, result := observed_get(
		{
			method              = .GET,
			url                 = os.args[1],
			timeout_ms          = 1000,
			response_bytes_max  = 1024,
			response_allocator  = context.allocator,
		},
	)
	defer delete(body)
	assert(result.status == .None && result.error.cause != nil && capture.calls == 1 && capture.code == .None)
	data, encoded := json.marshal(capture.calls)
	assert(encoded == nil)
	defer delete(data)
	fmt.println(string(data))
}

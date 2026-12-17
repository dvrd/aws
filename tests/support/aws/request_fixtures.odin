package aws

import "core:strings"
s3_request_signature :: proc(authorization: string) -> string {
	marker :: "Signature="
	at := strings.index(authorization, marker)
	if at < 0 {
		return ""
	}
	return authorization[at + len(marker):]
}

s3_request_header :: proc(request: S3_Request, name: string) -> string {
	for header in request.headers {
		if header.name == name {
			return header.value
		}
	}
	return ""
}

package aws

import "core:crypto/hash"
import "core:encoding/hex"

@(private)
s3_sha256 :: proc(data: []byte) -> string {
	digest: [32]byte
	hash.hash(.SHA256, data, digest[:])

	return string(hex.encode(digest[:], allocator = context.temp_allocator))
}

@(private)
s3_signature :: proc(
	secret, region, stamp, scope, canonical: string,
	service: string = "s3",
) -> string {
	digest, signature: [32]u8
	hash.hash(.SHA256, transmute([]byte)canonical, digest[:])
	sigv4_signature_from_digest(secret, region, service, stamp, []string{scope}, &digest, &signature)

	return string(hex.encode(signature[:], allocator = context.temp_allocator))
}

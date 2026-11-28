package aws

import "core:crypto/hash"
import "core:encoding/hex"

@(private)
s3_sha256 :: proc(data: []byte) -> string {
	digest: [32]byte
	hash.hash(.SHA256, data, digest[:])

	return string(hex.encode(digest[:], allocator = context.temp_allocator))
}

// Signs a canonical request given as a string, under the given scope. The secret
// and the keys derived from it stay on the stack and are erased before returning,
// so no copy outlives the caller's credentials. The signers stream their canonical
// requests through sigv4_sign instead; this form remains for fixtures.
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

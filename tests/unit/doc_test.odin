package aws

import "core:testing"
import "core:time"

// Unit tests of src/doc.odin: the values the package documentation states.

@(test)
documented_limits_are_the_real_ones :: proc(t: ^testing.T) {
	testing.expect_value(t, CREDENTIAL_REFRESH_MARGIN, 5 * time.Minute)
	testing.expect_value(t, CREDENTIAL_EXPIRY_SKEW, 15 * time.Second)
	testing.expect_value(t, CREDENTIAL_STATIC_REFRESH, 15 * time.Minute)
	testing.expect_value(t, S3_GET_BYTES_MAX, 64 * 1024 * 1024)
	testing.expect_value(t, S3_GET_TIMEOUT_MS, 120000)
	testing.expect_value(t, CREDENTIAL_METADATA_TIMEOUT_MS, 1500)
	testing.expect_value(t, SES_ADDRESS_BYTES, 254)
	testing.expect_value(t, SES_SUBJECT_BYTES, 200)
	testing.expect_value(t, SES_TEXT_BYTES, 8192)
	testing.expect_value(t, SES_TIMEOUT_MS, 15000)
	testing.expect_value(t, READ_PATH_BYTES, 4096)
}

//! Decision inside 0x2d32de0 for one identifier from a collected call stream.
use super::qword;

#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// The tag-one cleanup path rejoins the epilogue without dispatch.
    Cleanup,
    /// The target takes the unwrap failure edge before either helper.
    OutOfRange { index: u64 },
    /// Byte displacement from the array base at original r8 + 0x7c8.
    Dispatch { byte_offset: u64, helper: u64 },
}

/// Decode a logical snapshot of the first 40 result bytes from 0x2d2c6e0.
/// Supply the entry count from original r8 + 0x7d0. Unused bytes can be
/// zero-filled. This never reads native pointers or applies a cancellation.
pub fn route(result: &[u8; 40], count: u64) -> Route {
    if u32::from_le_bytes(result[..4].try_into().unwrap()) == 1 {
        return Route::Cleanup;
    }
    let (field, helper) = if result[8] & 1 != 0 {
        (16, 0x2a81a70)
    } else {
        (32, 0x2a81140)
    };
    let index = qword(result, field) / 10_000;
    if index >= count {
        return Route::OutOfRange { index };
    }
    Route::Dispatch {
        // Even u64::MAX / 10_000 fits after scaling by this stride.
        byte_offset: index * 0x510,
        helper,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_precedes_bounds_and_tests_only_low_dword() {
        let mut raw = [0xff; 40];
        raw[..4].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(route(&raw, 0), Route::Cleanup);
        raw[1] = 1;
        assert_eq!(
            route(&raw, 0),
            Route::OutOfRange {
                index: u64::MAX / 10_000
            }
        );
    }

    #[test]
    fn selector_and_quotient_boundaries() {
        for tag in 0..=255u8 {
            for value in [
                0,
                9999,
                10000,
                10001,
                19999,
                20000,
                u64::MAX - 1616,
                u64::MAX,
            ] {
                let mut raw = [0; 40];
                raw[8] = tag;
                let (selected, decoy, helper) = match tag % 2 {
                    0 => (32, 16, 0x2a81140),
                    _ => (16, 32, 0x2a81a70),
                };
                raw[selected..selected + 8].copy_from_slice(&value.to_le_bytes());
                raw[decoy..decoy + 8].copy_from_slice(&(!value).to_le_bytes());
                // #115 unsigned MUL high half followed by SHR 11.
                let index = ((value as u128 * 0x346dc5d63886594b) >> 75) as u64;
                assert_eq!(route(&raw, index), Route::OutOfRange { index });
                assert_eq!(
                    route(&raw, index + 1),
                    Route::Dispatch {
                        byte_offset: index * 1296,
                        helper
                    }
                );
            }
        }
    }
}

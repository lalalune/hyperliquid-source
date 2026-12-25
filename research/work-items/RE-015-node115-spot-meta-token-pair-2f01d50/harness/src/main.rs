//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x2f01d50..0x2f01e1d` (205 B, FDE index `43325`, `LSDA = None`, part of
//! #3929 / #11361 `info-api` `spotMeta` universe-row `"tokens"` serializer).
//!
//! Models the two-element unsigned JSON array serializer invoked via tail-jump
//! `0x2ec331a` from `0x2ec3260` (`SerializeMap::serialize_entry`):
//! - Writes `[` (`0x5b`) into the target `Vec<u8>`, falling back to
//!   `RawVecInner::reserve::do_reserve_and_handle` (`0x2ef3770`) on capacity
//!   exhaustion.
//! - Calls the out-of-line unsigned 64-bit decimal writer (`0x2ee1ee0`) with
//!   `pair[0]`.
//! - Writes `,` (`0x2c`) with reserve cold path (`0x2ef3770`), calls the
//!   decimal writer (`0x2ee1ee0`) with `pair[1]`, writes `]` (`0x5d`) with
//!   reserve cold path (`0x2ef3770`), and returns `Ok(())` (`xor eax, eax`,
//!   `LSDA = None`).
//!
//! Helper crate, trait, and symbol names (`ser_core`, `ser_json`,
//! `JsonSerializer`, `write_u64_vec`) are clean-room placeholders grounded in
//! observed ABI, buffer writes, and call targets, not recovered private names.

#![forbid(unsafe_code)]

use ser_core::Serialize;
use ser_json::JsonSerializer;
use std::hint::black_box;

fn main() {
    black_box(<[u64; 2] as Serialize>::serialize::<&mut JsonSerializer<&mut Vec<u8>>> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use ser_json::CompactFormatter;

    fn encode_pair(pair: &[u64; 2], initial_cap: usize) -> String {
        let mut buf = Vec::with_capacity(initial_cap);
        let mut ser = JsonSerializer {
            writer: &mut buf,
            formatter: CompactFormatter,
        };
        pair.serialize(&mut ser).expect("Vec<u8> serialization is infallible");
        String::from_utf8(buf).expect("valid ASCII JSON")
    }

    #[test]
    fn encodes_spot_meta_token_pairs_across_zero_small_and_u64_max() {
        assert_eq!(encode_pair(&[0, 0], 0), "[0,0]");
        assert_eq!(encode_pair(&[1, 0], 0), "[1,0]");
        assert_eq!(encode_pair(&[150, 0], 0), "[150,0]");
        assert_eq!(encode_pair(&[99, 100], 0), "[99,100]");
        assert_eq!(
            encode_pair(&[u64::MAX, 1234567890123456789], 0),
            "[18446744073709551615,1234567890123456789]"
        );
    }

    #[test]
    fn exercises_all_three_reserve_cold_paths() {
        // cap=0 hits `[` cold path; cap=1 hits `[` fast, `,` cold; exact pre-`]` cap hits `]` cold.
        for cap in 0..=16 {
            assert_eq!(encode_pair(&[42, 7], cap), "[42,7]");
        }
        // Explicitly force capacity exhaustion right before `]` (after `[1,2` = 4 bytes).
        let mut buf = Vec::with_capacity(4);
        buf.extend_from_slice(b"");
        let mut ser = JsonSerializer {
            writer: &mut buf,
            formatter: CompactFormatter,
        };
        [1u64, 2u64].serialize(&mut ser).unwrap();
        assert_eq!(buf, b"[1,2]");
    }

    #[test]
    fn appends_to_non_empty_json_object_key_prefix() {
        let mut buf = b"{\"tokens\":".to_vec();
        let mut ser = JsonSerializer {
            writer: &mut buf,
            formatter: CompactFormatter,
        };
        [107u64, 0u64].serialize(&mut ser).unwrap();
        assert_eq!(buf, b"{\"tokens\":[107,0]");
    }

    #[test]
    fn preserves_element_order_and_boundary_digits() {
        assert_eq!(encode_pair(&[9, 10], 8), "[9,10]");
        assert_eq!(encode_pair(&[10, 9], 8), "[10,9]");
        assert_eq!(encode_pair(&[999, 1000], 8), "[999,1000]");
        assert_eq!(encode_pair(&[1000, 999], 8), "[1000,999]");
    }

    #[test]
    fn serializer_error_uses_non_null_pointer_niche_size_8() {
        assert_eq!(std::mem::size_of::<Result<(), ser_json::Error>>(), 8);
        assert_eq!(std::mem::size_of::<[u64; 2]>(), 16);
    }
}

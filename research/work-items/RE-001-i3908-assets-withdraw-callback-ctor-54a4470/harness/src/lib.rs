#![forbid(unsafe_code)]

/// Clean-room 32-byte payload wrapper representing the withdraw-callback payload
/// copied by node #115 FDE `0x54a4470..0x54a4490` (32 B).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct CallbackPayload32 {
    pub words: [u64; 4],
}

/// Clean-room 40-byte tagged enum returned via sret (`rdi`) by node #115 FDE
/// `0x54a4470..0x54a4490`: copies the 32-byte payload into
/// `[rdi+0x08..rdi+0x28]` via two `movups` pairs and writes the 64-bit variant
/// discriminant `0x8000_0000_0000_0013` into `[rdi+0x00]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum WithdrawCallbackRecord {
    Empty = 0,
    Variant19(CallbackPayload32) = 0x8000_0000_0000_0013,
}

#[inline(never)]
pub fn construct_withdraw_callback_record(payload: CallbackPayload32) -> WithdrawCallbackRecord {
    WithdrawCallbackRecord::Variant19(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn layout_sizes_match_observed_offsets() {
        assert_eq!(size_of::<CallbackPayload32>(), 32);
        assert_eq!(size_of::<WithdrawCallbackRecord>(), 40);
    }

    #[test]
    fn constructor_preserves_all_four_qwords() {
        let payload = CallbackPayload32 {
            words: [0x1111_2222_3333_4444, 0x5555_6666_7777_8888, 0x9999_aaaa_bbbb_cccc, 0xdddd_eeee_ffff_0001],
        };
        assert_eq!(
            construct_withdraw_callback_record(payload),
            WithdrawCallbackRecord::Variant19(payload)
        );
    }

    #[test]
    fn constructor_zero_payload_round_trip() {
        let payload = CallbackPayload32 { words: [0; 4] };
        match construct_withdraw_callback_record(payload) {
            WithdrawCallbackRecord::Variant19(inner) => assert_eq!(inner, payload),
            WithdrawCallbackRecord::Empty => panic!("expected Variant19"),
        }
    }

    #[test]
    fn function_pointer_abi_matches_callback_site() {
        let ctor: fn(CallbackPayload32) -> WithdrawCallbackRecord = construct_withdraw_callback_record;
        let payload = CallbackPayload32 { words: [1, 2, 3, 4] };
        assert_eq!(ctor(payload), WithdrawCallbackRecord::Variant19(payload));
    }
}

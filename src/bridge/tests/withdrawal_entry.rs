use bridge::state::{withdrawal_entry, WithdrawalEntryError::*};

#[test]
fn amount_gate_precedes_lookup() {
    let cutoff = 922_337_203_685_477_580u64;
    for amount in [cutoff, cutoff + 1, 1 << 63, u64::MAX] {
        assert_eq!(
            withdrawal_entry(amount, || panic!("lookup reached")),
            Err(AmountOutOfRange(amount))
        );
    }
    for amount in [0, cutoff - 1] {
        let mut image = std::array::from_fn(|i| i as u8);
        image[..2].copy_from_slice(&[0xa2, 1]);
        assert_eq!(
            withdrawal_entry(amount, || image),
            Ok(std::array::from_fn(|i| i as u8 + 2))
        );
    }
}

#[test]
fn helper_error_keeps_full_image_including_overlap_at_96() {
    for tag in [0x9bu16, 0x2b, 0xa2, 0xa201, 0xffff] {
        let mut image = std::array::from_fn(|i| 255 - i as u8);
        image[..2].copy_from_slice(&tag.to_le_bytes());
        assert_eq!(withdrawal_entry(1, || image), Err(Forwarded(image)));
    }
}

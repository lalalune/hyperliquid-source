use bridge::BridgeRequest;

fn uint_word(value: u64) -> [u8; 32] {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

#[test]
fn validator_update_keeps_the_three_array_lengths_and_odd_tails_independent() {
    // At 0x44e8f00 each of the three vector conversions uses its own length.
    // Exercise the tuple encoder alone, without assuming a mismatched set is valid.
    let bytes = BridgeRequest::UpdateValidatorSet {
        epoch: u64::MAX,
        hot_addresses: vec![[0x11; 20], [0x22; 20], [0x33; 20]],
        cold_addresses: vec![],
        powers: vec![0, 1 << 63, u64::MAX],
    }
    .abi_encode();
    let words: &[[u8; 32]] = bytes.as_chunks::<32>().0;
    assert_eq!(bytes.len(), 16 * 32);
    assert_eq!(words[..5], [160, u64::MAX, 224, 352, 384].map(uint_word));
    assert_eq!(words[5], uint_word(18));
    assert_eq!(&words[6][..18], b"updateValidatorSet");
    assert_eq!(words[7], uint_word(3));
    for (word, octet) in words[8..11].iter().zip([0x11, 0x22, 0x33]) {
        assert_eq!(&word[..12], &[0; 12]);
        assert_eq!(&word[12..], &[octet; 20]);
    }
    assert_eq!(words[11], uint_word(0));
    assert_eq!(words[12..], [3, 0, 1 << 63, u64::MAX].map(uint_word));
}

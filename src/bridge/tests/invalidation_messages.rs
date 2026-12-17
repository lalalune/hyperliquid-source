use bridge::BridgeRequest;

#[test]
fn invalidation_messages_are_individual_fixed_words_in_input_order() {
    // At 0x3da7c40 the input advances by 32 bytes. The fold emits one
    // fixed-bytes token per element, including all-zero and repeated values.
    let distinct = std::array::from_fn(|i| i as u8);
    let messages = [distinct, [0; 32], distinct, [0xff; 32]];
    let encoded = BridgeRequest::InvalidateWithdrawals {
        messages: messages.to_vec(),
        nonce: u64::MAX,
    }
    .abi_encode();
    let (words, tail) = encoded.as_chunks::<32>();
    assert!(tail.is_empty());
    assert_eq!(words.len(), 6 + messages.len());
    assert_eq!(&words[1][24..], &160u64.to_be_bytes());
    assert_eq!(&words[2][24..], &u64::MAX.to_be_bytes());
    assert_eq!(&words[5][24..], &4u64.to_be_bytes());
    assert_eq!(&words[6..], &messages);
}

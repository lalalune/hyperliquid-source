use node115_bridge_request_abi::{WithdrawalKey, WithdrawalKeys};

#[test]
fn lookup_word_pairing() {
    let input = core::array::from_fn(|i| i as u8);
    let keys = WithdrawalKeys::from_caller(&input).unwrap();
    assert_eq!(keys.outer.word, 0x0f0e0d0c0b0a0908);
    assert_eq!(keys.nested.word, 0x0706050403020100);
    assert_eq!(&keys.outer.native_prefix()[8..], &input[88..108]);
    assert_eq!(&keys.nested.native_prefix()[8..], &input[108..128]);
}

#[test]
fn address_precedes_unsigned_numeric_tiebreak() {
    let mut a = WithdrawalKey {
        address: [0; 20],
        word: u64::MAX,
    };
    let mut b = WithdrawalKey {
        address: [0; 20],
        word: 0,
    };
    for i in 0..20 {
        b.address[i] = 1;
        assert!(a < b);
        b.address[i] = 0;
    }
    for word in [255, 65535, i64::MAX as u64, u64::MAX - 1] {
        a.word = word;
        b.word = word + 1;
        assert!(a < b);
    }
}

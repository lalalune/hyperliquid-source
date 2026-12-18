use event_flatten_115::flatten_words;
#[test]
fn all_front_back_consumption_boundaries() {
    for count in 0..=5 {
        let words: Vec<[u8;32]> = (0..count).map(|w| std::array::from_fn(|i| (w*37+i) as u8)).collect();
        let expected: Vec<u8> = words.iter().flat_map(|w| w.iter().copied()).collect();
        for front in 0..=expected.len() {
            for back in 0..=expected.len()-front {
                let mut iter = words.clone().into_iter().flatten();
                for _ in 0..front { iter.next(); }
                for _ in 0..back { iter.next_back(); }
                assert_eq!(flatten_words(iter), expected[front..expected.len()-back], "{count}/{front}/{back}");
            }
        }
    }
}
#[test]
fn event_three_uint_words_match_existing_reconstruction() {
    let values = [0,1,127,128,255,256,65535,65536,u32::MAX as u64,1u64<<32,u64::MAX];
    for a in values {for b in values {for c in values {
        // Target stores the low limb and zeroes the other three; Uint head
        // reverses limb order and byte order. No hash operation is involved.
        let words: Vec<[u8;32]> = [a,b,c].map(|v| {
            let limbs = [v,0,0,0];
            let mut word=[0;32];
            for (i,limb) in limbs.into_iter().rev().enumerate() {
                word[i*8..i*8+8].copy_from_slice(&limb.to_be_bytes());
            }
            word
        }).to_vec();
        let flat=flatten_words(words.into_iter().flatten());
        assert_eq!(flat.len(),96);
        assert_eq!(flat.as_slice(), node115_event_context_id::abi_preimage(a,b,c));
    }}}
}
#[test]
fn order_width_and_empty_controls() {
    let words=vec![[0x11;32],[0x22;32],[0x33;32]];
    let flat=flatten_words(words.clone().into_iter().flatten());
    let reversed=flatten_words(words.into_iter().rev().collect::<Vec<_>>().into_iter().flatten());
    assert_ne!(flat,reversed);
    assert_ne!(flat.len(),3*16);
    assert!(flatten_words(Vec::<[u8;32]>::new().into_iter().flatten()).is_empty());
}

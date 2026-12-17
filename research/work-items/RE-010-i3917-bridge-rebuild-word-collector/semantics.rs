//! Valid iterator boundary controls for the complete word collector.
use node115_bridge_word_flatten::collect_remaining;

#[test]
fn every_front_back_boundary_in_small_word_buffers() {
    let mut scenarios = 0;
    for count in 0..=4 {
        let words: Vec<[u8; 32]> = (0..count)
            .map(|w| core::array::from_fn(|b| (w * 32 + b) as u8))
            .collect();
        // The distinct byte sequence makes reversal, duplication, omissions and
        // accidental retention of consumed endpoints visible.
        let expected: Vec<u8> = (0..count * 32).map(|i| i as u8).collect();
        for front in 0..=expected.len() {
            for back in 0..=expected.len()-front {
                let mut it = words.clone().into_iter().flatten();
                for _ in 0..front { assert!(it.next().is_some()); }
                for _ in 0..back { assert!(it.next_back().is_some()); }
                let remaining = collect_remaining(it);
                assert_eq!(remaining, expected[front..expected.len()-back],
                           "words={count}, front={front}, back={back}");
                scenarios += 1;
            }
        }
    }
    assert_eq!(scenarios, 15845);
}

#[test]
fn alternating_end_consumption_and_exhaustion() {
    for count in [1,2,3,8] {
        let mut it = vec![[0x80;32];count].into_iter().flatten();
        for consumed in 0..count*32 {
            let byte = if consumed % 2 == 0 { it.next() } else { it.next_back() };
            assert_eq!(byte,Some(0x80));
        }
        assert_eq!(it.next(),None);
        assert_eq!(it.next_back(),None);
        assert!(collect_remaining(it).is_empty());
    }
}

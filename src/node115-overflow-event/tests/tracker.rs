use node115_overflow_event::overflow_event::{Kind, Site, last_site, reset};
use node115_overflow_event::tracker::Tracker;

#[test]
fn tracker_edges_replace_only_their_own_site() {
    let site = |line| {
        Some(Site {
            file: "l1/src/abci/hash_signature_tracker.rs",
            line,
        })
    };
    for (tracker, kind) in [(Tracker::K10, Kind::K10), (Tracker::K11, Kind::K11)] {
        for word in [0, 1, i64::MAX as u64, (1 << 63) + 1, u64::MAX] {
            reset();
            tracker.observe_result_word(1 << 63);
            assert_eq!(last_site(kind), None);
            tracker.observe_result_word(word);
            assert_eq!(last_site(kind), site(107));
        }
        // NEG sets OF for signed negation overflow. Compare every one-bit
        // perturbation of the skipped word against that instruction model.
        for bit in 0..64 {
            let word = (1u64 << 63) ^ (1u64 << bit);
            reset();
            tracker.observe_result_word(word);
            let (_, overflow) = (word as i64).overflowing_neg();
            assert_eq!(last_site(kind), if overflow { None } else { site(107) });
        }
        let left = std::array::from_fn(|i| i as u8);
        for i in 0..32 {
            tracker.observe_result_word(0);
            tracker.observe_pair(&left, &left);
            assert_eq!(last_site(kind), site(107));
            let mut right = left;
            right[i] ^= 1;
            tracker.observe_pair(&left, &right);
            tracker.observe_result_word(1 << 63);
            assert_eq!(last_site(kind), site(123));
        }
        // Exercise every possible PMOVMSKB result. Alternate the half
        // producing each clear bit so both PCMPEQB inputs influence PAND.
        for mask in 0..=u16::MAX {
            let mut right = left;
            for lane in 0..16 {
                if mask & (1 << lane) == 0 {
                    right[lane + 16 * (lane % 2)] ^= 0x80;
                }
            }
            tracker.observe_result_word(0);
            tracker.observe_pair(&left, &right);
            assert_eq!(
                last_site(kind),
                site(if mask == 0xffff { 107 } else { 123 })
            );
        }
    }
    Tracker::K11.observe_pair(&[0; 32], &[1; 32]);
    Tracker::K10.observe_result_word(0);
    assert_eq!(last_site(Kind::K10), site(107));
    assert_eq!(last_site(Kind::K11), site(123));
    reset();
    assert_eq!(last_site(Kind::K10), None);
    assert_eq!(last_site(Kind::K11), None);
}

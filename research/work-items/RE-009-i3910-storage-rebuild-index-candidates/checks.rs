#[path = "../../../src/node115-db/src/block_reader/index_value.rs"]
mod index_value;
use index_value::{IndexEntry, IndexValueEncoder};
use node115_block_handle_codec::BlockHandle;
fn h(offset: u64, size: u64) -> BlockHandle {
    BlockHandle { offset, size }
}
#[test]
fn null_is_both_words_and_state_advances() {
    for (previous, expected) in [
        (h(0, 0), vec![]),
        (h(0, 7), vec![3]),
        (h(9, 0), vec![10]),
        (h(9, 7), vec![3]),
    ] {
        let mut e = IndexValueEncoder::new(true, false);
        let first = e.encode(previous, b"ignored");
        assert!(first.delta.is_empty());
        let next = e.encode(h(21, 5), b"ignored");
        assert_eq!(next.absolute, vec![21, 5]);
        assert_eq!(next.delta, expected);
        // Returning to the sentinel must suppress the next delta, not retain
        // the most recent non-null handle.
        e.encode(h(0, 0), b"");
        assert!(e.encode(h(25, 8), b"").delta.is_empty());
    }
}
#[test]
fn selection_uses_prefix_not_just_restart() {
    for enabled in [false, true] {
        for key_enabled in [false, true] {
            let mut e = IndexValueEncoder::new(enabled, key_enabled);
            let a = e.encode(h(100, 20), b"a\0");
            assert_eq!(
                a.absolute,
                if key_enabled {
                    vec![100, 20, 2, 97, 0]
                } else {
                    vec![100, 20]
                }
            );
            assert_eq!(a.selected(0), a.absolute);
            let b = e.encode(h(125, 18), b"b\xff");
            assert_eq!(
                b.absolute,
                if key_enabled {
                    vec![125, 18, 2, 98, 255]
                } else {
                    vec![125, 18]
                }
            );
            let expected_delta = if !enabled {
                vec![]
            } else if key_enabled {
                vec![3, 2, 98, 255]
            } else {
                vec![3]
            };
            assert_eq!(b.delta, expected_delta);
            // The second entry need not be a restart to have a zero shared prefix.
            for shared in [0, 1, 8, usize::MAX] {
                let delta = enabled && shared != 0;
                assert_eq!(
                    b.selected(shared),
                    if delta { &b.delta } else { &b.absolute }
                );
                let (v, rest) =
                    IndexEntry::read(b.selected(shared), delta.then_some(h(100, 20)), key_enabled)
                        .unwrap();
                assert_eq!(v.handle, h(125, 18));
                assert!(rest.is_empty());
                assert_eq!(
                    v.first_internal_key,
                    key_enabled.then_some(b"b\xff".as_slice())
                );
            }
        }
    }
}
#[test]
fn wrapping_and_missing_candidate_are_preserved() {
    let mut e = IndexValueEncoder::new(true, true);
    let first = e.encode(h(u64::MAX, 1), b"");
    assert_eq!(first.selected(1), b""); // Native caller precondition, no fallback.
    let b = e.encode(h(5, u64::MAX), b"");
    assert_eq!(b.delta, [3, 0]);
    let (v, rest) = IndexEntry::read(b.selected(1), Some(h(u64::MAX, 1)), true).unwrap();
    assert_eq!(v.handle, h(5, u64::MAX));
    assert!(rest.is_empty());
    assert_eq!(v.first_internal_key, Some(b"".as_slice()));
}

#[test]
fn selected_values_preserve_boundaries_and_reject_truncation() {
    let mut e = IndexValueEncoder::new(true, true);
    e.encode(h(100, 20), b"first");
    let candidate = e.encode(h(125, 18), b"b\xff");
    for shared in [0, 1] {
        let value = candidate.selected(shared);
        let base = (shared != 0).then_some(h(100, 20));
        for cut in 0..value.len() {
            assert!(IndexEntry::read(&value[..cut], base, true).is_err());
        }
        let mut with_suffix = value.to_vec();
        with_suffix.extend_from_slice(&[0xa5, 0x5a]);
        let (entry, suffix) = IndexEntry::read(&with_suffix, base, true).unwrap();
        assert_eq!(entry.handle, h(125, 18));
        assert_eq!(suffix, [0xa5, 0x5a]);
    }
}

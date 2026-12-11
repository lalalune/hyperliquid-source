use node115_base::lock_id::held::{HELD, HeldRow, Identity, Query, contains, contains_in};
use std::{
    cell::RefCell,
    mem::{offset_of, size_of},
    panic::catch_unwind,
};

thread_local! {
    static ALTERNATE: RefCell<Vec<HeldRow>> = const { RefCell::new(Vec::new()) };
}

fn key(bytes: &'static [u8], word: u32, token: u64) -> Identity {
    Identity { bytes, word, token }
}

#[test]
fn compares_only_the_identity_across_all_rows() {
    let needle = key(b"needle", u32::MAX, u64::MAX);
    let same_bytes = Box::leak(Box::new(*b"needle"));
    assert_ne!(needle.bytes.as_ptr(), same_bytes.as_ptr());
    let candidates = [
        key(b"needle", 0, u64::MAX),
        key(b"needle", u32::MAX, 0),
        key(b"needl", u32::MAX, u64::MAX),
        key(b"needlx", u32::MAX, u64::MAX),
        key(same_bytes, u32::MAX, u64::MAX),
    ];
    let query = Query {
        identity: needle,
        enabled: 1,
    };
    assert!(!contains(&query));
    for (index, identity) in candidates.into_iter().enumerate() {
        HELD.with_borrow_mut(|rows| {
            rows.push(HeldRow {
                identity,
                context: [u64::MAX; 3],
            })
        });
        assert_eq!(contains(&query), index == 4);
    }
    assert!(!contains_in(&ALTERNATE, &needle));
    assert!(contains_in(&HELD, &needle));
    assert!(!std::thread::spawn(move || contains(&query)).join().unwrap());
    HELD.with_borrow_mut(|rows| rows.clear());
    let empty = key(b"", 0, 0);
    ALTERNATE.with_borrow_mut(|rows| {
        rows.push(HeldRow {
            identity: empty,
            context: [0; 3],
        })
    });
    assert!(contains_in(&ALTERNATE, &empty));
}

#[test]
fn only_one_enabled_value_enters_an_incompatible_borrow() {
    let identity = key(b"", 0, 0);
    HELD.with_borrow_mut(|_| {
        for enabled in 0..=u8::MAX {
            let result = catch_unwind(|| contains(&Query { identity, enabled }));
            if enabled == 1 {
                assert!(result.is_err());
            } else {
                assert!(!result.unwrap());
            }
        }
    });
    assert!(!contains_in(&HELD, &identity));
}

#[test]
fn layout_matches_the_strided_native_loads() {
    assert_eq!(size_of::<HeldRow>(), 56);
    assert_eq!(offset_of!(Identity, bytes), 0);
    assert_eq!(offset_of!(Identity, word), 16);
    assert_eq!(offset_of!(Identity, token), 24);
    assert_eq!(offset_of!(Query, enabled), 32);
    assert_eq!(offset_of!(HeldRow, context), 32);
}

// SPDX-License-Identifier: MIT
#[path = "../src/owned.rs"]
mod owned;

use node115_rpc_flat_materializer::{RingView, Row};
use owned::materialize_owned;
use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

const HIT: [u8; 32] = [2; 32];
const MISS: [u8; 32] = [3; 32];
const ROWS: [Row; 3] = [
    Row {
        key: HIT,
        value: 11,
    },
    Row {
        key: HIT,
        value: 12,
    },
    Row {
        key: HIT,
        value: 13,
    },
];

#[test]
fn seam_aliases_transfer_only_on_success() {
    let ring = RingView::new(&ROWS, 2, 3).unwrap();
    let root = Arc::new(11);
    for (keys, hits, success) in [
        (&[][..], 0, true),
        (&[MISS, HIT], 0, false),
        (&[HIT, MISS, HIT], 1, false),
        (&[HIT, HIT], 2, true),
        (&[HIT, HIT, HIT, HIT, HIT, MISS, HIT], 5, false),
    ] {
        let mut calls = 0;
        let result = materialize_owned(&ring, keys, |word| {
            assert_eq!(word, *root);
            assert_eq!(Arc::strong_count(&root), 1 + calls);
            calls += 1;
            Arc::clone(&root)
        });
        assert_eq!(calls, hits);
        assert_eq!(result.as_ref().map(Vec::len), success.then_some(hits));
        assert_eq!(Arc::strong_count(&root), if success { 1 + hits } else { 1 });
        drop(result);
        assert_eq!(Arc::strong_count(&root), 1);
    }
}

struct Slot<'a> {
    index: usize,
    fail: Option<usize>,
    released: &'a RefCell<Vec<usize>>,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.released.borrow_mut().push(self.index);
        if Some(self.index) == self.fail {
            panic!("injected final release");
        }
    }
}

#[test]
fn release_unwind_skips_current_slot_and_finishes_suffix() {
    let ring = RingView::new(&ROWS, 0, 3).unwrap();
    for len in [1, 2, 4, 5, 9] {
        let mut keys = vec![HIT; len];
        keys.extend([MISS, HIT]);
        for fail in (0..len).map(Some).chain([None]) {
            let released = RefCell::new(Vec::new());
            let mut acquired = 0;
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                materialize_owned(&ring, &keys, |_| {
                    let index = acquired;
                    acquired += 1;
                    Slot {
                        index,
                        fail,
                        released: &released,
                    }
                })
            }));
            assert_eq!(acquired, len);
            assert_eq!(*released.borrow(), (0..len).collect::<Vec<_>>());
            println!(
                "release {len} {} {:?}",
                fail.unwrap_or(len),
                released.borrow()
            );
            match outcome {
                Ok(result) => assert!(fail.is_none() && result.is_none()),
                Err(payload) => {
                    assert!(fail.is_some());
                    assert_eq!(
                        payload.downcast_ref::<&str>(),
                        Some(&"injected final release")
                    );
                }
            }
        }
    }
}

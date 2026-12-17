// SPDX-License-Identifier: MIT
//! Target-grounded unit and adversarial boundary tests for `node115-rpc-flat-materializer`
//! (Node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_rpc_flat_materializer::{DomainError, RingView, Row, SearchResult};

fn key(byte: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = byte;
    k
}

fn key_tail(head_byte: u8, tail_byte: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = head_byte;
    k[31] = tail_byte;
    k
}

fn row(byte: u8, value: u64) -> Row {
    Row {
        key: key(byte),
        value,
    }
}

#[test]
fn header_bounds_validation() {
    // Empty backing slice requires head == 0 and live_length == 0.
    assert!(RingView::new(&[], 0, 0).is_ok());
    assert_eq!(RingView::new(&[], 1, 0).err(), Some(DomainError::InvalidHeader));
    assert_eq!(RingView::new(&[], 0, 1).err(), Some(DomainError::InvalidHeader));

    let rows = [row(1, 10), row(2, 20)];
    assert_eq!(RingView::new(&rows, 2, 0).err(), Some(DomainError::InvalidHeader));
    assert_eq!(RingView::new(&rows, 0, 3).err(), Some(DomainError::InvalidHeader));
    // Nonempty backing slice with live_length == 0 allows any valid head < capacity.
    assert!(RingView::new(&rows, 1, 0).is_ok());
}

#[test]
fn zero_live_value_and_unsorted_live_keys_rejected_while_inactive_rows_ignored() {
    // Inactive slot (index 0) has value 0 and out-of-order key 0xff; live starts at head=1, len=2.
    let rows = [
        Row { key: key(0xff), value: 0 },
        row(10, 100),
        row(20, 200),
    ];
    let view = RingView::new(&rows, 1, 2).expect("inactive slot must be ignored");
    assert_eq!(
        view.search(&key(10)),
        SearchResult::Found {
            logical_index: 0,
            physical_index: 1,
            value: 100,
        }
    );

    // Zero value inside live region is refused.
    let zero_live = [row(10, 100), row(20, 0)];
    assert_eq!(
        RingView::new(&zero_live, 0, 2).err(),
        Some(DomainError::ZeroLiveValue)
    );

    // Unsorted live region across wrapped seam is refused.
    let unsorted_wrap = [row(5, 1), row(10, 2)]; // head=1, live=2 -> logical [10, 5]
    assert_eq!(
        RingView::new(&unsorted_wrap, 1, 2).err(),
        Some(DomainError::UnsortedLiveKeys)
    );

    // Zero live value takes precedence over unsorted check when encountered on the same row.
    let zero_and_unsorted = [row(20, 1), row(10, 0)];
    assert_eq!(
        RingView::new(&zero_and_unsorted, 0, 2).err(),
        Some(DomainError::ZeroLiveValue)
    );
}

#[test]
fn empty_live_search_and_materialize() {
    let rows = [Row { key: key(99), value: 0 }];
    let view = RingView::new(&rows, 0, 0).unwrap();
    assert_eq!(
        view.search(&key(1)),
        SearchResult::Missing { insertion_index: 0 }
    );
    assert_eq!(view.materialize(&[]), Some(vec![]));
    assert_eq!(view.materialize(&[key(1)]), None);
}

#[test]
fn contiguous_search_duplicates_take_last_equal_and_missing_insertion_indices() {
    let rows = [
        row(10, 101),
        row(20, 201),
        row(20, 202),
        row(20, 203),
        row(40, 401),
    ];
    let view = RingView::new(&rows, 0, 5).unwrap();

    // Duplicate key resolves to last equal row in the segment.
    assert_eq!(
        view.search(&key(20)),
        SearchResult::Found {
            logical_index: 3,
            physical_index: 3,
            value: 203,
        }
    );

    // Boundary misses: before first, between keys, after last.
    assert_eq!(
        view.search(&key(5)),
        SearchResult::Missing { insertion_index: 0 }
    );
    assert_eq!(
        view.search(&key(30)),
        SearchResult::Missing { insertion_index: 4 }
    );
    assert_eq!(
        view.search(&key(50)),
        SearchResult::Missing { insertion_index: 5 }
    );
}

#[test]
fn wrapped_seam_equality_selects_physical_row_zero_immediately() {
    // Physical layout:
    //   [0]: key(20), val 200  <- seam (second segment starts here, logical_index = 2)
    //   [1]: key(20), val 201  <- later duplicate in second segment
    //   [2]: key(30), val 300
    //   [3]: key(10), val 100  <- head (first segment: [3, 4], first_length = 2)
    //   [4]: key(20), val 199  <- duplicate in first segment
    let rows = [
        row(20, 200),
        row(20, 201),
        row(30, 300),
        row(10, 100),
        row(20, 199),
    ];
    let view = RingView::new(&rows, 3, 5).unwrap();

    // Exact node #115 seam tie rule: rows[0].key == query immediately returns logical first_length (physical 0).
    assert_eq!(
        view.search(&key(20)),
        SearchResult::Found {
            logical_index: 2,
            physical_index: 0,
            value: 200,
        }
    );

    // Query < seam key searches first segment only.
    assert_eq!(
        view.search(&key(10)),
        SearchResult::Found {
            logical_index: 0,
            physical_index: 3,
            value: 100,
        }
    );
    assert_eq!(
        view.search(&key(15)),
        SearchResult::Missing { insertion_index: 1 }
    );

    // Query > seam key searches second segment only (offset by first_length = 2).
    assert_eq!(
        view.search(&key(30)),
        SearchResult::Found {
            logical_index: 4,
            physical_index: 2,
            value: 300,
        }
    );
    assert_eq!(
        view.search(&key(25)),
        SearchResult::Missing { insertion_index: 4 }
    );
    assert_eq!(
        view.search(&key(35)),
        SearchResult::Missing { insertion_index: 5 }
    );
}

#[test]
fn unsigned_32byte_lexicographic_order_and_all_or_nothing_materialize() {
    let rows = [
        Row { key: key_tail(0x80, 0x01), value: 3 },
        Row { key: [0xff; 32], value: 4 },
        Row { key: [0x00; 32], value: 1 },
        Row { key: key_tail(0x7f, 0xff), value: 2 },
    ];
    // Wrapped: head=2, live=4 -> logical order [0x00.., 0x7f..ff, 0x80..01, 0xff..]
    let view = RingView::new(&rows, 2, 4).unwrap();

    // Repeated queries preserve order and duplicates.
    let queries = [[0xff; 32], [0x00; 32], [0xff; 32], key_tail(0x80, 0x01)];
    assert_eq!(view.materialize(&queries), Some(vec![4, 1, 4, 3]));

    // A single missing key anywhere yields None (all-or-nothing).
    let with_miss = [[0x00; 32], key_tail(0x80, 0x00), [0xff; 32]];
    assert_eq!(view.materialize(&with_miss), None);

    // Empty query slice succeeds with empty Vec.
    assert_eq!(view.materialize(&[]), Some(vec![]));
}

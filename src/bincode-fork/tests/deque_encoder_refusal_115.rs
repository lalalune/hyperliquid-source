//! The 80 refused rows of the #115 `0x5826dc0` ring-sequence encoder, replayed with a refusing allocator.
//!
//! Rows come from research/work-items/RE-005-i3907-deque-encoder-emulation/vectors.tsv. In each refused row
//! #115 calls the allocation-error handler 0x141e264 on the n-th request and does not return; the row fixes
//! the vector it leaves behind (bytes, length, capacity) and the requests up to the refused one. Here the
//! n-th request returns null. Complete rows are checked by deque_encoder_emulation_115.rs.
//!
//! For 0x141e264 compare the prefix and request trace before refusing growth.
//! The default writer returns an error. The node writer must abort in a child.

#[path = "support/growth.rs"]
pub mod growth;

use bincode_fork::{Encode, standard};
use std::collections::VecDeque;

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-deque-encoder-emulation/vectors.tsv");
const VALUES: [u64; 10] = [
    0,
    1,
    250,
    251,
    0xFFFF,
    0x10000,
    0xFFFF_FFFF,
    1 << 32,
    u64::MAX,
    0x0123_4567_89AB_CDEF,
];

fn element(i: usize) -> ([u8; 20], u64) {
    let mut addr = [0u8; 20];
    for (k, b) in addr.iter_mut().enumerate() {
        *b = (0x11 * i + k) as u8;
    }
    (addr, VALUES[i % VALUES.len()])
}

/// Build the same physical ring as the target row: capacity `cap`, first element at slot `head`.
fn ring(cap: usize, head: usize, len: usize) -> VecDeque<([u8; 20], u64)> {
    let mut deque = VecDeque::with_capacity(cap);
    assert_eq!(deque.capacity(), cap);
    for _ in 0..head {
        deque.push_back(element(99));
    }
    for _ in 0..head {
        deque.pop_front();
    }
    deque.extend((0..len).map(element));
    assert_eq!(deque.capacity(), cap);
    let (first, second) = deque.as_slices();
    let room = cap.saturating_sub(head);
    assert_eq!(
        (first.len(), second.len()),
        (len.min(room), len - len.min(room))
    );
    deque
}

#[test]
fn ring_sequence_encoder_refusals_leave_node115_vector_state() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "deque_cap\thead\tlen\twriter_cap\trefuse\toutcome\tcap\tsize\tbytes\trequests"
    );
    let mut checked = 0;
    for row in growth::rows(lines) {
        let f = &row.fields;
        assert_eq!(f.len(), 10, "{f:?}");
        if f[5] != "refused" {
            continue;
        }
        let deque_cap: usize = f[0].parse().unwrap();
        let head: usize = f[1].parse().unwrap();
        let len: usize = f[2].parse().unwrap();
        let writer_cap: usize = f[3].parse().unwrap();
        let deque = ring(deque_cap, head, len);
        row.encode(0, writer_cap, 4, standard(), |enc| deque.encode(enc));
        checked += 1;
    }
    assert_eq!(checked, 80);
}

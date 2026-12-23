use node115_peer_address_admission::{Admission, PeerAddress, admit_ring, ring_search};
use std::collections::VecDeque;

fn key(last: u8) -> [u8; 20] {
    let mut id = [0x80; 20];
    id[19] = last;
    id
}

#[test]
fn every_split_and_insertion_boundary() {
    assert_eq!(size_of::<PeerAddress>(), 24);
    assert_eq!(std::mem::offset_of!(PeerAddress, address), 20);
    let empty = VecDeque::new();
    assert_eq!(ring_search(&empty, &key(0)), Err(0));
    assert_eq!(
        admit_ring(&empty, &key(0), [127, 0, 0, 1]),
        Admission::Loopback
    );
    // Shift the physical head without changing the final logical order.
    for head in 0..8 {
        let row = |i: u8| PeerAddress {
            identity: key(121 + i * 2),
            address: [10, 0, 0, i],
        };
        let mut ring = VecDeque::with_capacity(8);
        ring.extend((0..head).map(row));
        ring.extend((0..8 - head).map(row));
        for i in 0..head {
            ring.pop_front();
            ring.push_back(row(8 - head + i));
        }
        assert_eq!(ring.as_slices().1.len(), head as usize);
        for i in 0..8 {
            let entry = row(i);
            assert_eq!(ring_search(&ring, &entry.identity), Ok(i as usize));
            assert_eq!(
                admit_ring(&ring, &entry.identity, entry.address),
                Admission::Matched
            );
            assert_eq!(
                admit_ring(&ring, &entry.identity, [10, 0, 0, i ^ 1]),
                Admission::Mismatched
            );
        }
        for i in 0..=8 {
            let absent = key(120 + 2 * i);
            assert_eq!(ring_search(&ring, &absent), Err(i as usize));
            // A valid insertion position must never select its neighbor.
            assert_eq!(
                admit_ring(&ring, &absent, row(i).address),
                Admission::Missing
            );
        }
    }
}

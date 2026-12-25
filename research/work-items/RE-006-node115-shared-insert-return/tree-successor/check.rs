use insert::{
    SlabHeader,
    journal::Book,
    splice::{InsertFrame, OwnerState},
};
use std::io::{self, Read};
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut d = &data[..];
    while !d.is_empty() {
        let mut take = |n| {
            let (a, b) = d.split_at(n);
            d = b;
            a
        };
        let q = |x: &[u8]| u64::from_le_bytes(x.try_into().unwrap());
        let book = if q(take(8)) == 0 { Book::A } else { Book::B };
        let free = q(take(8));
        let context = q(take(8));
        let total = q(take(8));
        let ring_ptr = q(take(8));
        let mut record = vec![37; book.stride()];
        let mut frame = InsertFrame {
            scratch_next: 17,
            record: &mut record,
        };
        let mut state = OwnerState {
            header: SlabHeader {
                capacity: 4,
                length: free,
                counter: 0,
                head: 0,
            },
            slots: &mut [[0; 272]; 4],
            level: take(128).try_into().unwrap(),
            total,
            ring: &mut [[0xce; 32]; 3],
        };
        assert_eq!(q(&state.level[56..64]), ring_ptr);
        for i in 0..free {
            let r = &mut state.slots[i as usize];
            r[0] = 2;
            r[8] = (i + 1) as u8;
        }
        let mut out = vec![0; book.stride()];
        let root = q(take(8));
        let count = q(take(8));
        let nodes = take(count as usize * 384);
        let resolve = |addr: u64| nodes.get(addr.checked_sub(root)? as usize..);
        for k in 0..3 {
            let argument = take(12).try_into().unwrap();
            let order = take(272).try_into().unwrap();
            let index = if k == 2 {
                state.place_tree(
                    book, &mut frame, order, context, argument, resolve, &mut out,
                )
            } else {
                state.place(book, &mut frame, order, context, argument, None, &mut out)
            }
            .unwrap();
            let h = state.header;
            for v in [index, h.capacity, h.length, h.counter, h.head, state.total] {
                assert_eq!(v, q(take(8)));
            }
            assert_eq!(state.level.as_slice(), take(128));
            assert_eq!(state.slots.as_flattened(), take(1088));
            assert_eq!(state.ring.as_flattened(), take(96));
            assert_eq!(out, take(book.stride()));
            assert_eq!(frame.scratch_next, q(take(8)));
            assert_eq!(frame.record, take(book.stride()));
        }
    }
}

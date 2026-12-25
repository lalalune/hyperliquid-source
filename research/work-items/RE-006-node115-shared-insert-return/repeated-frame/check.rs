use insert::{SlabHeader, journal::Book, splice::InsertFrame};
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
        let mut total = q(take(8));
        let scratch_next = q(take(8));
        let context = q(take(8));
        let mut record = take(book.stride()).to_vec();
        let mut frame = InsertFrame {
            scratch_next,
            record: &mut record,
        };
        let mut h = SlabHeader {
            capacity: 4,
            length: free,
            counter: total,
            head: 0,
        };
        let mut slots = [[0; 272]; 4];
        for i in 0..free {
            let r = &mut slots[i as usize];
            r[0] = 2;
            r[8] = (i + 1) as u8;
        }
        let mut level = [0; 128];
        let mut out = vec![0; book.stride()];
        for _ in 0..4 {
            let carry = (q(take(8)), q(take(8)));
            let order = take(272).try_into().unwrap();
            let index = frame
                .push(
                    book, &mut slots, &mut h, &mut level, order, carry, context, &mut total,
                    &mut out,
                )
                .unwrap();
            for v in [index, h.capacity, h.length, h.counter, h.head, total] {
                assert_eq!(v, q(take(8)));
            }
            assert_eq!(level.as_slice(), take(128));
            assert_eq!(slots.as_flattened(), take(1088));
            assert_eq!(out, take(book.stride()));
            assert_eq!(frame.scratch_next, q(take(8)));
            assert_eq!(frame.record, take(book.stride()));
        }
    }
}

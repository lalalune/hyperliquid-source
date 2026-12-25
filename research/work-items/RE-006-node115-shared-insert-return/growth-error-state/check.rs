use insert::{
    SlabHeader,
    journal::{Book, prepare},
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
        let second = q(take(8)) == 1;
        let n = q(take(8)) as usize;
        let carry = (q(take(8)), q(take(8)));
        let mut h = SlabHeader {
            capacity: 2,
            length: 2,
            counter: q(take(8)),
            head: 2,
        };
        let mut total = q(take(8));
        let context = q(take(8));
        let mut order = take(272).try_into().unwrap();
        let rows: [[u8; 272]; 2] = std::array::from_fn(|_| take(272).try_into().unwrap());
        let event = prepare(&rows, (1, 1), carry, &order, context, total);
        let prior = take(n * book.stride());
        let mut dest = vec![0x57; 16 * 712];
        let result = event
            .growth_error_state(
                book,
                prior,
                second.then_some(dest.as_mut_slice()),
                &mut h,
                &mut order,
                &mut total,
            )
            .unwrap();
        for v in [
            total,
            h.capacity,
            h.length,
            h.counter,
            h.head,
            result.capacity as u64,
            result.length as u64,
        ] {
            assert_eq!(v, q(take(8)));
        }
        let expected = take(272);
        assert_eq!(&order[..24], &expected[..24]);
        if !second || event.next.is_some() {
            assert_eq!(&order[24..32], &expected[24..32]);
        }
        assert_eq!(&order[32..], &expected[32..]);
        if second {
            let end = result.offset + 77;
            let expected = take(end);
            let skip = result.offset + 16;
            assert_eq!(&dest[..skip], &expected[..skip]);
            if event.next.is_some() {
                assert_eq!(&dest[skip..skip + 8], &expected[skip..skip + 8]);
            }
            assert_eq!(&dest[skip + 8..end], &expected[skip + 8..]);
        }
    }
}

use insert::{SlabHeader, journal::Book, splice::insert_both_relocated};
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
        let carry = (q(take(8)), q(take(8)));
        let context = q(take(8));
        let j = q(take(8)) as usize;
        let prior = take(j * book.stride());
        let mut journal = vec![0; (2 * j).max(4) * book.stride()];
        let order = take(272).try_into().unwrap();
        let mut h = SlabHeader {
            capacity: q(take(8)),
            length: q(take(8)),
            counter: q(take(8)),
            head: q(take(8)),
        };
        let mut total = q(take(8));
        let mut level = take(128).try_into().unwrap();
        let old: [[u8; 272]; 8] = std::array::from_fn(|_| take(272).try_into().unwrap());
        let mut slots = [[0; 272]; 8];
        let (index, event) = insert_both_relocated(
            book,
            prior,
            &mut journal,
            &old[..h.length as usize],
            &mut slots,
            &mut h,
            &mut level,
            order,
            carry,
            context,
            &mut total,
        )
        .unwrap();
        for v in [
            index,
            event.capacity as u64,
            event.length as u64,
            h.capacity,
            h.length,
            h.counter,
            h.head,
            total,
        ] {
            assert_eq!(v, q(take(8)));
        }
        assert_eq!(level.as_slice(), take(128));
        assert_eq!(event.offset, prior.len());
        let prefix = &journal[event.offset..][..77];
        let miss = prefix[8] == 0;
        for (i, row) in slots.iter().enumerate() {
            let expected = take(272);
            if i == index as usize && miss {
                assert_eq!(&row[..24], &expected[..24]);
                assert_eq!(&row[32..], &expected[32..]);
            } else {
                assert_eq!(row.as_slice(), expected);
            }
        }
        assert_eq!(&journal[..event.offset], take(event.offset));
        let expected = take(77);
        assert_eq!(&prefix[..16], &expected[..16]);
        if !miss {
            assert_eq!(&prefix[16..24], &expected[16..24]);
        }
        assert_eq!(&prefix[24..], &expected[24..]);
    }
}

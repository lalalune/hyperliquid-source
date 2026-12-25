use insert::journal::{Book, prepare};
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
        let n = q(take(8)) as usize;
        let carry = (q(take(8)), q(take(8)));
        let context = q(take(8));
        let order = take(272).try_into().unwrap();
        let rows: [[u8; 272]; 2] = std::array::from_fn(|_| take(272).try_into().unwrap());
        let event = prepare(&rows, (1, 1), carry, order, context, 0);
        let prior = take(n * book.stride());
        let mut dest = vec![0x57; 16 * 712];
        let result = event.relocate_journal(book, prior, &mut dest).unwrap();
        for v in [
            book.stride(),
            result.capacity,
            result.length,
            result.offset,
            event.total as usize,
        ] {
            assert_eq!(v as u64, q(take(8)));
        }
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

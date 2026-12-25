use insert::journal::*;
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
        let mut q = || u64::from_le_bytes(take(8).try_into().unwrap());
        let book = if q() == 0 { Book::A } else { Book::B };
        let tail = (q(), q());
        let carry = (q(), q());
        let context = q();
        let total = q();
        let stride = q();
        let expected = q();
        let prev = (q(), q());
        let next = (q(), q());
        let order = take(272).try_into().unwrap();
        let slots: [Slot; 2] = [take(272).try_into().unwrap(), take(272).try_into().unwrap()];
        let prefix = take(77);
        let got = prepare(&slots, tail, carry, order, context, total);
        assert_eq!(book.stride() as u64, stride);
        assert_eq!(got.total, expected);
        assert_eq!(got.previous, prev);
        assert_eq!(
            got.next,
            match next.0 {
                0 => None,
                1 => Some(next.1),
                _ => panic!(),
            }
        );
        assert_eq!(&got.prefix[..16], &prefix[..16]);
        if got.next.is_some() {
            assert_eq!(&got.prefix[16..24], &prefix[16..24]);
        }
        assert_eq!(&got.prefix[24..], &prefix[24..]);
    }
}

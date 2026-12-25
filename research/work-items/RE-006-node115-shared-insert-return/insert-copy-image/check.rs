use insert::journal::{Book, prepare_copy_image};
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
        let scratch = q(take(8));
        let total = q(take(8));
        let context = q(take(8));
        let mut order = take(272).try_into().unwrap();
        let slots: [[u8; 272]; 2] = std::array::from_fn(|_| take(272).try_into().unwrap());
        let mut record = take(book.stride()).to_vec();
        let event = prepare_copy_image(
            book,
            &slots,
            (1, 83),
            carry,
            &mut order,
            context,
            total,
            scratch,
            &mut record,
        )
        .unwrap();
        assert_eq!(event.total, q(take(8)));
        assert_eq!(order.as_slice(), take(272));
        assert_eq!(record.as_slice(), take(book.stride()));
    }
}

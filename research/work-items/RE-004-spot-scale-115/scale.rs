//! Layout model of #115 0x50ea210. Field names are provisional.
use std::cell::Cell;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Buffer = Option<Vec<[u64; 4]>>;
#[repr(u64)]
pub enum Sub {
    A([u64; 4], Buffer, [u64; 9]),
    B([u64; 4], Buffer, [u64; 9]),
}
#[repr(C)]
pub struct Rec {
    kind: u64,
    balance: [u64; 2],
    start: [u64; 4],
    fields: Fields,
    pad: [u64; 4],
    id: u64,
    address: [u8; 20],
    key: [u8; 17],
}
#[allow(dead_code)] // Ownership is observable via drop glue.
pub struct Fields {
    first: Buffer,
    extra: Option<Sub>,
}
#[repr(C)]
pub struct Token {
    prefix: [u8; 73],
    decimals: u8,
    tail: [u8; 270],
}
#[repr(C)]
pub struct Meta {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<Token>,
}
#[repr(C)]
pub struct Row {
    pair: [u64; 2],
    amount: f64,
    id: u64,
    address: [u8; 20],
    key: [u8; 17],
}
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
// One rounding after each multiply, including beyond 10^22.
const POW: [f64; 256] = {
    let mut a = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        a[i] = a[i - 1] * 10.0;
        i += 1;
    }
    a
};
#[no_mangle]
pub fn convert([a, b]: [Rec; 2], index: &Cell<usize>, meta: &Meta) -> [Row; 2] {
    #[inline]
    fn make(r: Rec, index: &Cell<usize>, meta: &Meta) -> Row {
        let id = r.id;
        let pair = [r.start[0], r.start[1]];
        let amount = if r.kind == 1 {
            let base = index.get();
            let which = meta.pair(base)[0];
            let token = meta.token(which);
            r.balance[0] as f64 / POW[token.decimals as usize]
        } else {
            0.0
        };
        Row {
            pair,
            amount,
            id,
            address: r.address,
            key: r.key,
        }
    }
    let x = make(a, index, meta);
    let y = make(b, index, meta);
    // Stage both byte-array copies before filling the numeric columns.
    // The direct [x, y] return has a different first-row store schedule.
    fn tail(r: &Row) -> Row {
        Row {
            address: r.address,
            key: r.key,
            pair: [0; 2],
            amount: 0.,
            id: 0,
        }
    }
    let mut out = [tail(&x), tail(&y)];
    out[0].pair = x.pair;
    out[0].amount = x.amount;
    out[0].id = x.id;
    out[1].pair = y.pair;
    out[1].amount = y.amount;
    out[1].id = y.id;
    out
}
const _: () = assert!(std::mem::size_of::<Rec>() == 296 && std::mem::size_of::<Row>() == 72);

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(d: u8) -> Meta {
        let token = |decimals| Token {
            prefix: [0; 73],
            decimals,
            tail: [0; 270],
        };
        Meta {
            pairs: vec![[2; 4], [1, 0, 0, 0]],
            tokens: vec![token(0), token(d)],
        }
    }

    fn record(tag: u64, balance: u64, b: u8) -> Rec {
        let id = u64::from(b);
        Rec {
            kind: tag,
            balance: [balance, !balance],
            start: [id, !id, 0, 0],
            fields: Fields {
                first: Some(vec![[1; 4]]),
                extra: Some(Sub::B([0; 4], Some(vec![[2; 4]]), [0; 9])),
            },
            pad: [0; 4],
            id,
            address: [b; 20],
            key: [!b; 17],
        }
    }

    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<Token>(), 344);
        assert_eq!(offset_of!(Token, decimals), 73);
        assert_eq!(offset_of!(Rec, fields) + offset_of!(Fields, extra), 56);
        assert_eq!(offset_of!(Rec, fields) + offset_of!(Fields, first), 192);
        assert_eq!(offset_of!(Rec, id), 248);
        assert_eq!(offset_of!(Rec, address), 256);
        assert_eq!(offset_of!(Rec, key), 276);
        assert_eq!(offset_of!(Row, amount), 16);
        assert_eq!(offset_of!(Row, address), 32);
        assert_eq!(offset_of!(Row, key), 52);
    }

    #[test]
    fn selected_pair_and_both_rows() {
        let [x, y] = convert(
            [record(1, 125, 3), record(1, 225, 7)],
            &Cell::new(1),
            &meta(2),
        );
        assert_eq!((x.amount, y.amount), (1.25, 2.25));
        for (row, b) in [(x, 3u8), (y, 7)] {
            assert_eq!(row.id, b as u64);
            assert_eq!(row.pair, [b as u64, !(b as u64)]);
            assert_eq!(row.address, [b; 20]);
            assert_eq!(row.key, [!b; 17]);
        }
    }

    #[test]
    fn unsigned_conversion_and_table_end() {
        let balances = || [record(1, u64::MAX, 1), record(1, (1 << 53) + 1, 2)];
        let [x, y] = convert(balances(), &Cell::new(1), &meta(0));
        assert_eq!(x.amount, 18446744073709551616.);
        assert_eq!(y.amount, 9007199254740992.);
        // Little-endian binary64 read at VA 0x7cab68 + 8*d.
        for (d, bits) in [(25, 0x45208b2a2c280290), (255, 0x74e10cb132c2ff63)] {
            let [a, _] = convert(balances(), &Cell::new(1), &meta(d));
            assert_eq!(a.amount, x.amount / f64::from_bits(bits));
        }
    }

    #[test]
    fn other_tags_skip_invalid_index() {
        let rows = convert(
            [record(0, 1, 3), record(2, 1, 4)],
            &Cell::new(usize::MAX),
            &meta(0),
        );
        assert!(rows.iter().all(|r| r.amount.to_bits() == 0));
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn pair_at_length() {
        convert([record(1, 0, 1), record(0, 0, 2)], &Cell::new(2), &meta(0));
    }

    #[test]
    #[should_panic(expected = "Option::unwrap")]
    fn token_at_length_on_second_side() {
        convert([record(0, 0, 1), record(1, 0, 2)], &Cell::new(0), &meta(0));
    }
}

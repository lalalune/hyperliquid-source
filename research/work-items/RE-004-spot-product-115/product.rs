#![allow(dead_code)]
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(u64)]
pub enum Kind {
    A,
    B,
}
type Buffer = Option<Vec<[u64; 4]>>;
#[repr(u64)]
pub enum Sub {
    A([u64; 4], Buffer, [u64; 9]),
    B([u64; 4], Buffer, [u64; 9]),
}
#[repr(C)]
pub struct Rec {
    kind: Kind,
    start: [u64; 6],
    fields: Fields,
    end: [u64; 10],
}
pub struct Fields {
    first: Buffer,
    extra: Option<Sub>,
}
#[repr(C)]
pub struct Both {
    pair: [Rec; 2],
    a: u64,
    b: u64,
    c: u64,
    product: u64,
    zero: u64,
    id: [u32; 3],
    flag: bool,
}
#[no_mangle]
pub fn combine(input: [Result<Rec, u8>; 2]) -> Result<[Rec; 2], u8> {
    let [a, b] = input;
    match (a, b) {
        (Ok(a), Ok(b)) => Ok([a, b]),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}
#[no_mangle]
pub fn checked(b: u64, id: [u32; 3], flag: bool, a: u64, c: u64, pair: [Rec; 2]) -> Option<Both> {
    let product = a.checked_mul(c)?;
    if product >= i64::MAX as u64 {
        return None;
    }
    Some(Both {
        pair,
        a,
        b,
        c,
        product,
        zero: 0,
        id,
        flag,
    })
}
const _: () = assert!(size_of::<Rec>() == 296 && size_of::<Both>() == 648);
fn main() {
    std::hint::black_box((combine as *const (), checked as *const ()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn row(n: u64) -> Rec {
        Rec {
            kind: if n == 0 { Kind::A } else { Kind::B },
            start: [n; 6],
            fields: Fields {
                first: Some(vec![[n; 4]]),
                extra: Some(Sub::B([0; 4], Some(vec![[n; 4]; 2]), [0; 9])),
            },
            end: [n; 10],
        }
    }
    #[test]
    fn layout() {
        assert_eq!(size_of::<Result<Rec, u8>>(), 296);
        assert_eq!(size_of::<Option<Both>>(), 648);
        assert_eq!(offset_of!(Rec, fields) + offset_of!(Fields, extra), 56);
        assert_eq!(offset_of!(Rec, fields) + offset_of!(Fields, first), 192);
        assert_eq!(offset_of!(Both, product), 616);
        assert_eq!(offset_of!(Both, flag), 644);
    }
    #[test]
    fn precedence() {
        assert_eq!(combine([Err(11), Err(13)]).err(), Some(11));
        assert_eq!(combine([Ok(row(1)), Err(13)]).err(), Some(13));
        assert_eq!(combine([Err(11), Ok(row(1))]).err(), Some(11));
        let [a, b] = combine([Ok(row(7)), Ok(row(9))]).unwrap();
        assert_eq!((a.start[0], b.start[0]), (7, 9));
    }
    #[test]
    fn boundaries() {
        let limit = i64::MAX as u64;
        for (a, c) in [
            (0, u64::MAX),
            (u64::MAX, 0),
            (1, limit - 1),
            (1, limit),
            (2, 1 << 62),
            (1 << 63, 2),
            (u64::MAX, u64::MAX),
        ] {
            let got = checked(19, [1, 2, 3], true, a, c, [row(0), row(1)]);
            let wide = u128::from(a) * u128::from(c);
            assert_eq!(got.is_some(), wide < u128::from(limit));
            if let Some(v) = got {
                assert_eq!(
                    (v.a, v.b, v.c, v.product, v.zero),
                    (a, 19, c, wide as u64, 0)
                );
                assert_eq!((v.id, v.flag, v.pair[1].end[0]), ([1, 2, 3], true, 1));
            }
        }
    }
}

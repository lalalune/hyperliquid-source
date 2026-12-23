use super::*;
use std::mem::offset_of;

// Test doubles isolate the two helper boundaries. Only the quote boundary
// cases below model the accepted pair path at 0x3c06980.
pub(super) unsafe fn opposite(
    classes: &Classes,
    i: usize,
    price: NonZeroU64,
    m: &Meta,
) -> Result<(usize, NonZeroU64), u8> {
    assert!(std::ptr::eq(classes, &m.classes));
    assert_eq!(i, 0);
    let p = 100_000_000u64.checked_sub(price.get()).ok_or(8u8)?;
    Ok((1, NonZeroU64::new(p).ok_or(9u8)?))
}

pub(super) unsafe fn adjust([mut a, mut b]: [Rec; 2], c: &mut Context) -> [Result<Rec, u8>; 2] {
    assert_ne!(c.0, c.2);
    assert_eq!(c.3.spots[1][0], *c.4);
    assert_eq!(*c.7, 42);
    *c.1 = [*c.5, c.6.get()];
    match *c.5 {
        11 => [Err(11), Err(12)],
        12 => [Ok(a), Err(12)],
        _ => {
            if *c.0 {
                b.start[1] = 1
            } else {
                a.start[1] = 1
            }
            [Ok(a), Ok(b)]
        }
    }
}

fn data(n: usize) -> Buffer {
    let (ptr, len, capacity) = vec![[1u64; 4]; n].into_raw_parts();
    Buffer { capacity, ptr, len }
}
fn row(x: u64) -> Rec {
    let missing = Buffer {
        capacity: 1 << 63,
        ptr: std::ptr::null_mut(),
        len: 0,
    };
    Rec {
        kind: Kind::A,
        start: [x, 0, 0, 0, 0, 0],
        fields: Fields {
            first: if x == 1 { data(2) } else { missing },
            extra: Some(Sub(Side::B, [0; 4], data(x as usize - 1), [0; 9])),
        },
        end: [0; 10],
    }
}
fn input(price: u64, size: u64, flag: bool) -> Input {
    Input {
        pair: [row(1), row(2)],
        index: 0,
        price,
        size: [size],
        product: 55,
        zero: 98,
        id: [7, 8, 9],
        flag,
    }
}
fn meta() -> Meta {
    Meta {
        spots: vec![[13, 42, 0, 0], [7, 0, 0, 0]],
        gap: [0; 6],
        classes: Classes {
            a: IndexMap::from([(13, 19)]),
            skip: [0; 0x90 - size_of::<IndexMap<usize, usize>>()],
            b: IndexMap::from([(19, Outcome([0; 18]))]),
        },
        extra: [0; 0x200 - 0x48 - size_of::<Classes>()],
        denied: BTreeSet::new(),
    }
}
#[test]
fn layout() {
    assert_eq!(
        (
            size_of::<Rec>(),
            size_of::<Input>(),
            size_of::<Result<Option<Both>, u8>>()
        ),
        (296, 648, 648)
    );
    assert_eq!(offset_of!(Rec, fields) + offset_of!(Fields, first), 0xc0);
    assert_eq!(offset_of!(Rec, fields) + offset_of!(Fields, extra), 0x38);
    assert_eq!(offset_of!(Sub, 2), 0x28);
    assert_eq!(
        (
            offset_of!(Input, index),
            offset_of!(Input, price),
            offset_of!(Input, size)
        ),
        (592, 600, 608)
    );
    assert_eq!(
        (
            offset_of!(Both, price),
            offset_of!(Both, index),
            offset_of!(Both, id),
            offset_of!(Both, flag)
        ),
        (592, 600, 632, 644)
    );
    assert_eq!(
        (
            offset_of!(Meta, classes),
            offset_of!(Classes, b),
            offset_of!(Meta, denied)
        ),
        (72, 144, 512)
    );
}
#[test]
fn zero_precedes_bounds_and_membership() {
    let mut m = meta();
    m.spots.clear();
    assert!(matches!(route(&m, input(0, 1, false), None), Err(9)));
}
#[test]
#[should_panic(expected = "index out of bounds")]
fn bad_input_index() {
    let mut x = input(1, 1, true);
    x.index = 2;
    let _ = route(&meta(), x, None);
}
#[test]
#[should_panic(expected = "index out of bounds")]
fn bad_paired_index() {
    let mut m = meta();
    m.spots.truncate(1);
    let _ = route(&m, input(1, 1, true), None);
}
#[test]
fn excluded_and_missing() {
    let mut m = meta();
    let check = |m: &Meta| {
        assert!(matches!(
            route(m, input(100_000_001, 1, true), None),
            Ok(None)
        ))
    };
    m.denied.extend(0..50);
    check(&m);
    m.denied.clear();
    m.classes.a.insert(0, 0);
    m.classes.b.insert(0, Outcome([0; 18]));
    m.classes.a.insert(13, 18);
    check(&m);
    m.classes.a.clear();
    check(&m);
    m.classes.a.insert(9, 19);
    check(&m);
    m.classes.a.insert(13, 19);
    m.classes.b.clear();
    check(&m);
}
#[test]
fn quote_errors_precede_adjustment() {
    let mut bal = [1, 2];
    for (p, e) in [(100_000_000, 9), (100_000_001, 8)] {
        assert_eq!(
            route(&meta(), input(p, 11, true), Some(&mut bal)).err(),
            Some(e)
        );
        assert_eq!(bal, [1, 2]);
    }
}
#[test]
fn paired_output() {
    let mut m = meta();
    for k in 30..60 {
        m.classes.a.insert(k, k);
        m.classes.b.insert(k, Outcome([0; 18]));
    }
    for flag in [false, true] {
        let x = route(&m, input(30_000_000, 4, flag), None)
            .unwrap()
            .unwrap();
        assert_eq!(
            (x.index, x.price, x.size, x.product, x.zero),
            (1, 70_000_000, 4, 280_000_000, 0)
        );
        assert_eq!((x.flag, x.id), (!flag, [7, 8, 9]));
        assert_eq!(x.pair.map(|r| r.start[0]), [2, 1]);
        let mut bal = [0; 2];
        let y = route(&m, input(30_000_000, 4, flag), Some(&mut bal))
            .unwrap()
            .unwrap();
        assert_eq!(bal, [4, 70_000_000]);
        assert_eq!(y.pair.map(|r| r.start[1]), [flag as u64, (!flag) as u64]);
    }
}
#[test]
fn error_priority_and_writes() {
    for e in [11, 12] {
        let mut bal = [0; 2];
        assert_eq!(
            route(&meta(), input(1, e, true), Some(&mut bal)).err(),
            Some(e as u8)
        );
        assert_eq!(bal, [e, 99_999_999]);
    }
}
#[test]
fn product_bounds() {
    let run = |p, q| route(&meta(), input(p, q, false), None);
    let last = i64::MAX as u64 - 1;
    assert_eq!(run(99_999_999, last).unwrap().unwrap().product, last);
    assert!(matches!(run(99_999_999, last + 1), Err(17)));
    assert!(matches!(run(99_999_998, 1 << 63), Err(17)));
    assert_eq!(run(1, 0).unwrap().unwrap().product, 0);
}

use super::*;
use std::mem::{offset_of, size_of};

fn record(n: u64) -> Rec {
    Rec {
        kind: Kind::A,
        start: [n; 6],
        fields: Fields {
            first: Some(vec![[n; 4]; 2]),
            extra: Some(Sub::B([n; 4], Some(vec![[n; 4]]), [n; 9])),
        },
        end: [0; 10],
    }
}
fn item(i: u64) -> Both {
    Both {
        pair: [record(i), record(i + 10)],
        price: 100 + i,
        index: i,
        size: 2,
        product: 200 + 2 * i,
        zero: 0,
        id: [i as u32; 3],
        flag: true,
    }
}
fn meta() -> Meta {
    Meta {
        script: Default::default(),
    }
}

// Scripted outcomes isolate the consuming iterator from the unresolved route body.
pub(super) unsafe fn route(
    m: &Meta,
    r: Input,
    b: Option<&mut [u64; 2]>,
) -> Result<Option<Both>, Error> {
    assert_eq!(r.price, 100 + r.index);
    assert_eq!(r.pair[0].start[0], r.index);
    m.script.borrow_mut().push(r.index);
    match r.index {
        0 => Err(Error::ZeroPrice),
        1 => Ok(None),
        2 => Err(Error::Product),
        3 => panic!("scripted unwind"),
        _ => {
            if let Some(v) = b {
                v[0] += 1;
            }
            let [left, right] = r.pair;
            Ok(Some(Both {
                pair: [right, left],
                price: 100_000_000 - r.price,
                index: r.index + 7,
                size: r.size,
                product: 0,
                zero: 0,
                id: r.id,
                flag: !r.flag,
            }))
        }
    }
}
#[test]
fn layout() {
    assert_eq!(size_of::<Rec>(), 296);
    assert_eq!(size_of::<Both>(), 648);
    assert_eq!(size_of::<Input>(), 648);
    assert_eq!(size_of::<Result<Option<Both>, Error>>(), 648);
    assert_eq!(size_of::<Option<Error>>(), 1);
    assert_eq!(offset_of!(Both, price), 592);
    assert_eq!(offset_of!(Both, index), 600);
    assert_eq!(offset_of!(Input, index), 592);
    assert_eq!(offset_of!(Input, price), 600);
    assert_eq!(offset_of!(Input, flag), 644);
    assert_eq!(Error::Missing as u8, 23);
}
#[test]
fn empty() {
    let m = meta();
    assert!(collect_rows(vec![], &m, None).unwrap().is_empty());
    assert!(m.script.borrow().is_empty());
}
#[test]
fn success() {
    let m = meta();
    let mut b = [1, 2];
    let items = vec![item(4), item(6)];
    let start = items.as_ptr();
    let out = collect_rows(items, &m, Some(&mut b)).unwrap();
    assert_eq!(out.as_ptr(), start);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].index, 11);
    assert_eq!(out[1].pair[0].start[0], 16);
    assert_eq!(b, [3, 2]);
    assert_eq!(*m.script.borrow(), [4, 6]);
}
#[test]
fn residual() {
    for (fail, code) in [(0, 9), (1, 23), (2, 17)] {
        for n in 0..=3 {
            let m = meta();
            let mut items: Vec<_> = (4..7).map(item).collect();
            items.insert(n, item(fail));
            let error = collect_rows(items, &m, None).err().unwrap();
            assert_eq!(error as u8, code);
            assert_eq!(m.script.borrow().len(), n + 1);
        }
    }
}
#[test]
fn unwind() {
    let m = meta();
    let f = || collect_rows(vec![item(5), item(3), item(4)], &m, None);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err());
    assert_eq!(*m.script.borrow(), [5, 3]);
}

#[test]
fn spare_capacity_survives_collection() {
    let mut items = Vec::with_capacity(19);
    items.extend((4..8).map(item));
    let before = (items.as_ptr(), items.capacity());
    let out = collect_rows(items, &meta(), None).unwrap();
    assert_eq!((out.as_ptr(), out.capacity()), before);
    assert_eq!(out.len(), 4);
    assert_eq!(out.last().unwrap().index, 14);
}

#[test]
fn panic_positions_stop_consumption() {
    for n in 0..=3 {
        let m = meta();
        let mut input: Vec<_> = (4..7).map(item).collect();
        input.insert(n, item(3));
        let mut b = [0, 0];
        let call = || collect_rows(input, &m, Some(&mut b));
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).is_err());
        assert_eq!(b, [n as u64, 0]);
        assert_eq!(m.script.borrow().len(), n + 1);
    }
}

#![forbid(unsafe_code)]
use clone_5b518c0::{clone_records_into, reserve_samples, Details, Record};

fn rec(n: u8) -> Record {
    let w = u64::from(n);
    Record {
        key: [n; 20],
        details: Details {
            flag: n % 2 == 1,
            amount: w * 3,
            first: Some(w),
            second: None,
            third: (n % 3 == 0).then_some(w + 9),
            words: [1, 2, u32::from(n)],
            small: (n % 2 == 0).then_some(n),
        },
    }
}
fn recs(r: std::ops::Range<u8>) -> Vec<Record> {
    r.map(rec).collect()
}

#[test]
fn layout() {
    assert_eq!((size_of::<Record>(), align_of::<Record>()), (96, 8));
    assert_eq!(size_of::<Details>(), 72);
    assert_eq!(std::mem::offset_of!(Record, key), 0x48);
    assert_eq!(std::mem::offset_of!(Details, amount), 0x30);
    assert_eq!(std::mem::offset_of!(Details, words), 0x38);
    assert_eq!(std::mem::offset_of!(Details, small), 0x44);
    assert_eq!(std::mem::offset_of!(Details, flag), 0x46);
}
#[test]
fn every_length_pair() {
    for s in 0..9 {
        for t in 0..9 {
            let (src, mut dst) = (recs(0..s), recs(100..100 + t));
            clone_records_into(&src, &mut dst);
            assert_eq!(src, dst);
        }
    }
}
#[test]
fn truncation_keeps_allocation() {
    let (src, mut dst) = (recs(0..2), recs(50..60));
    let (p, c) = (dst.as_ptr(), dst.capacity());
    clone_records_into(&src, &mut dst);
    assert_eq!((dst.as_ptr(), dst.capacity(), dst.len()), (p, c, 2));
}
#[test]
fn extension_within_capacity_keeps_allocation() {
    let src = recs(0..8);
    let mut dst = Vec::with_capacity(8);
    dst.push(rec(77));
    let p = dst.as_ptr();
    clone_records_into(&src, &mut dst);
    assert_eq!(dst.as_ptr(), p);
    assert_eq!(src, dst);
}
#[test]
fn reserve_helper() {
    let mut v = Vec::new();
    reserve_samples(&mut v, 10);
    assert!(v.capacity() >= 10);
}

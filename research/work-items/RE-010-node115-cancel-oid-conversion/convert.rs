//! Numeric cancellation row projection for #115. No per-order execution.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Request {
    order: u64,
    asset: u32,
}

pub enum Id {
    Numeric(u64),
    Client([u8; 16]),
}

#[repr(C)]
pub struct Cancel {
    asset: u32,
    id: Id,
}

#[inline(never)]
pub fn convert(input: Vec<Request>) -> Vec<Cancel> {
    input
        .into_iter()
        .map(|r| Cancel {
            asset: r.asset,
            id: Id::Numeric(r.order),
        })
        .collect()
}

fn main() {
    std::hint::black_box(convert as *const ());
}

#[test]
fn numeric_rows() {
    use std::mem::{offset_of, size_of};
    assert_eq!((size_of::<Request>(), offset_of!(Request, asset)), (16, 8));
    assert_eq!((size_of::<Cancel>(), offset_of!(Cancel, id)), (32, 8));
    for n in [0, 1, 2, 9999, 10000] {
        let rows = (0..n)
            .map(|i| Request {
                order: u64::MAX - i as u64,
                asset: i,
            })
            .collect();
        let out = convert(rows);
        assert_eq!(out.len(), n as usize);
        for (i, row) in out.into_iter().enumerate() {
            assert_eq!(row.asset, i as u32);
            assert!(matches!(row.id, Id::Numeric(id) if id == u64::MAX - i as u64));
        }
    }
}

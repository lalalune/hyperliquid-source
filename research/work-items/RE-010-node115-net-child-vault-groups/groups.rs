//! RE-010 #3924. Selector after the arm-13 length guard in 0x2bdb920.
#![allow(improper_ctypes)]

use std::collections::BTreeSet;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Unobserved alternatives stand in for the error size, alignment and tag range.
#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Other([u128; 6]) = 0,
    Detail(Vec<String>) = 5,
    Spot = 0x174,
    Last = 0x1a1,
}

pub enum Asset {
    Perp(u64),
    Spot(u64),
}

#[repr(C)]
pub struct Context {
    pre: [u8; 0x90],
    meta: [u64; 230],
    dexes: [u64; 8],
}

type Out = Result<Option<BTreeSet<u64>>, Error>;

#[cfg(not(test))]
unsafe extern "Rust" {
    fn resolve(id: u32, dexes: &[u64; 8], meta: &[u64; 230]) -> Result<Asset, Error>;
}

#[no_mangle]
pub fn net_groups(ids: &BTreeSet<u32>, ctx: &Context) -> Out {
    let mut groups = BTreeSet::new();
    for &id in ids {
        // The object keeps the classification call external. Tests supply
        // an ABI-compatible fixture in place of the real classifier.
        match unsafe { resolve(id, &ctx.dexes, &ctx.meta) }? {
            Asset::Perp(n) => {
                groups.insert(n / 10_000);
            }
            Asset::Spot(_) => return Err(Error::Spot),
        }
    }
    Ok(Some(groups))
}

#[cfg(not(test))]
fn main() {
    std::hint::black_box(net_groups as *const ());
}

#[cfg(test)]
unsafe fn resolve(id: u32, dexes: &[u64; 8], meta: &[u64; 230]) -> Result<Asset, Error> {
    assert_eq!((dexes[0], meta[0]), (7, 3));
    match id {
        7 => Ok(Asset::Spot(10_000)),
        8 => Err(Error::Detail(vec!["classifier".into()])),
        9 => Ok(Asset::Perp(u64::MAX)),
        _ => Ok(Asset::Perp(id as u64)),
    }
}

#[test]
fn groups_and_failures() {
    use std::mem::{offset_of, size_of};
    assert_eq!(
        (offset_of!(Context, meta), offset_of!(Context, dexes)),
        (0x90, 0x7c0)
    );
    assert_eq!(
        (size_of::<Out>(), size_of::<Result<Asset, Error>>()),
        (112, 112)
    );
    let ctx = Context {
        pre: [0; 0x90],
        meta: [3; 230],
        dexes: [7; 8],
    };
    let groups = |ids: &[u32]| net_groups(&ids.iter().copied().collect(), &ctx);
    assert_eq!(groups(&[]).unwrap(), Some(BTreeSet::new()));
    assert_eq!(
        groups(&[10_001, 9_999, 10_000, 0, 9]).unwrap(),
        Some(BTreeSet::from([0, 1, u64::MAX / 10_000]))
    );
    assert!(matches!(groups(&[8, 7, 1]), Err(Error::Spot)));
    assert!(matches!(groups(&[8, 1]), Err(Error::Detail(s)) if s == ["classifier"]));
    let many: Vec<_> = (1..=10_000).rev().map(|i| i * 10_000).collect();
    assert_eq!(groups(&many).unwrap(), Some((1..=10_000).collect()));
}

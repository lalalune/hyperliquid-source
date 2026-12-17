//! Clean-room rebuild of node #115 FDEs 0x2c42360 and 0x55a27e0 (two CGU copies of one body, 611 B each, issue 3920):
//! walk a moved (asset, flag) collection (VecDeque or BTreeMap) and store each flag on the asset entry of
//! clearinghouse asset / 10000, ignoring assets the clearinghouse does not hold.
//! Offsets, constants and call shapes are read from the target disassembly; names and types are invented (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Error enum: 0x64 = asset not in this clearinghouse (payload: asset), 0x156 = unknown perp dex index.
/// The unused variants give it out-of-line drop glue; the 16-byte alignment sets the stack layout
/// (an 8-byte-aligned stand-in shifts every frame slot, cfg neg_align8).
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    #[cfg(not(neg_align8))]
    Pad([u128; 6]) = 0,
    #[cfg(neg_align8)]
    Pad([u64; 13]) = 0,
    Small(u16, u32) = 1,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    BadAsset(u64) = 0x64,
    S3(String) = 0x100,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}

/// 32-byte asset entry; the flag byte is at +0x1c.
pub struct Asset { _p: [u8; 0x1c], pub flag: u8, _q: [u8; 3] }

/// Clearinghouse (0x510 B): asset entries Vec at +0, own perp dex index at +0x50.
#[repr(C)]
pub struct Ch { pub assets: Vec<Asset>, _p: [u8; 0x50 - 0x18], pub pdi: u64, _q: [u8; 0x510 - 0x58] }

impl Ch {
    pub fn asset_mut(&mut self, asset: u64) -> Result<&mut Asset, L1Error> {
        let pdi = asset / 10000;
        if pdi == self.pdi {
            #[cfg(not(neg_checked_index))]
            let idx = asset % 10000;
            #[cfg(neg_checked_index)]
            let idx = asset - pdi * 10000;
            if let Some(a) = self.assets.get_mut(idx as usize) {
                return Ok(a);
            }
        }
        Err(L1Error::BadAsset(asset))
    }
}

/// Moved collection: the VecDeque capacity niche (i64::MIN) marks the map variant.
pub enum Coll { Deque(VecDeque<(u64, u8)>), Map(BTreeMap<u64, u8>) }
pub enum CollIter { Deque(vec_deque::IntoIter<(u64, u8)>), Map(btree_map::IntoIter<u64, u8>) }
impl Iterator for CollIter {
    type Item = (u64, u8);
    fn next(&mut self) -> Option<(u64, u8)> {
        match self {
            CollIter::Deque(i) => i.next(),
            CollIter::Map(i) => i.next(),
        }
    }
}
impl IntoIterator for Coll {
    type Item = (u64, u8);
    type IntoIter = CollIter;
    fn into_iter(self) -> CollIter {
        match self {
            Coll::Deque(d) => CollIter::Deque(d.into_iter()),
            Coll::Map(m) => CollIter::Map(m.into_iter()),
        }
    }
}

/// By-value argument whose field holds the collection. Moving the field out copies it first,
/// which is what loads all four words before the variant test (cfg neg_direct_param passes Coll itself).
pub struct Upd { pub coll: Coll }

#[cfg(not(neg_direct_param))]
#[inline(never)]
pub fn dexreg_apply(chs: &mut [Ch], upd: Upd) {
    for (asset, flag) in upd.coll {
        let ch = chs.get_mut((asset / 10000) as usize).ok_or(L1Error::UnknownPdi).unwrap();
        if let Ok(a) = ch.asset_mut(asset) {
            a.flag = flag;
        }
    }
}

#[cfg(neg_direct_param)]
#[inline(never)]
pub fn dexreg_apply(chs: &mut [Ch], upd: Coll) {
    for (asset, flag) in upd {
        let ch = chs.get_mut((asset / 10000) as usize).ok_or(L1Error::UnknownPdi).unwrap();
        if let Ok(a) = ch.asset_mut(asset) {
            a.flag = flag;
        }
    }
}

fn main() {
    let chs: &mut [Ch] = std::hint::black_box(None::<&mut [Ch]>).unwrap();
    #[cfg(not(neg_direct_param))]
    dexreg_apply(chs, std::hint::black_box(None::<Upd>).unwrap());
    #[cfg(neg_direct_param)]
    dexreg_apply(chs, std::hint::black_box(None::<Coll>).unwrap());
}

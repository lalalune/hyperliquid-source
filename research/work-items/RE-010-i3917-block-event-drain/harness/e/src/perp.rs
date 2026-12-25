//! Asset lookups of the perpetual markets (node file l1/src/perp_meta.rs) and the record parts that use them.
use super::book::{self, Done, Match, RawFill, Side, Users};
use super::{long, opaque, Address, FillBody, Level};
use std::{cell::Cell, mem::MaybeUninit};

#[repr(C)] pub struct Asset { pub name: String, words: [u8; 5], decimals: u8, tail: [u8; 2] }
#[repr(C)] pub struct Meta { assets: Vec<Asset>, pad: [u64; 7], dex: u64 }
pub(crate) const POW: [f64; 256] = { let mut a = [1.0; 256]; let mut i = 1; while i < 256 { a[i] = a[i - 1] * 10.0; i += 1; } a };
#[derive(Debug, Clone, Copy)] #[repr(C)] pub struct Row { pub(crate) twap_id: Option<u64>, pub(crate) amount: f64, pub(crate) id: u64, pub(crate) address: Address, pub(crate) key: [u8; 17] }
impl Meta {
    #[inline]
    fn get(&self, asset: u64) -> Option<&Asset> { if asset / 10_000 == self.dex { self.assets.get((asset % 10_000) as usize) } else { None } }
    #[inline]
    fn info(&self, asset: u64) -> &Asset { self.get(asset).unwrap() }
    /// 0x3915c40
    pub fn name_of(asset: u64, t: &Meta) -> String {
        let mut out = String::new();
        if asset / 10_000 == t.dex {
            if let Some(e) = t.assets.get((asset % 10_000) as usize) { out = e.name.clone(); }
        }
        out
    }
    #[inline] pub fn name(&self, asset: u64) -> String { Self::name_of(asset, self) }
    #[inline] pub fn px(&self, px: u64, asset: u64) -> f64 { px_to_f64::<()>(px, asset, self) }
    #[inline] pub fn level(&self, level: book::Level, asset: u64) -> Level {
        match level {
            book::Level::New(id, sz) => Level::New(id, sz_to_f64::<()>(sz, asset, self)),
            book::Level::Update(a, b) => Level::Update(sz_to_f64::<()>(a, asset, self), sz_to_f64::<()>(b, asset, self)),
            book::Level::Remove => Level::Remove,
        }
    }
}
/// 0x50bea90
pub fn px_to_f64<M>(px: u64, asset: u64, meta: &Meta) -> f64 { px as f64 / POW[(6 - meta.info(asset).decimals) as usize] }
/// 0x50beb30
pub fn sz_to_f64<M>(sz: u64, asset: u64, meta: &Meta) -> f64 { if sz == 0 { return 0.0 } sz as f64 / POW[meta.info(asset).decimals as usize] }
/// 0x50e9eb0: only the interface is modelled here; RE-004-i3908-p02i-perp-scale has the body.
pub fn scale<M>([a, b]: [Side; 2], index: &Cell<u64>, meta: &Meta) -> [Row; 2] {
    #[inline]
    fn make<M>(r: Side, index: &Cell<u64>, meta: &Meta) -> Row {
        let (id, twap_id) = (r.id, r.twap);
        let amount = r.start.map_or(0.0, |sz| if sz == 0 { 0.0 } else { let asset = meta.info(index.get()); sz as f64 / POW[asset.decimals as usize] });
        Row { twap_id, amount, id, address: r.user, key: r.key }
    }
    let x = make::<M>(a, index, meta);
    let y = make::<M>(b, index, meta);
    [x, y]
}
/// 0x545fa30: interface only.
pub fn fill<M>(d: &Done<Match>, meta: &Meta, users: &Users) -> (Address, RawFill) {
    let mut x = MaybeUninit::uninit();
    long(&raw const *d as *const u8);
    long(&raw const *d as *const u8);
    long(&raw const *d as *const u8);
    long(&raw const *d as *const u8);
    opaque(&raw const *meta as *const u8);
    opaque(&raw const *users as *const u8);
    opaque(x.as_mut_ptr() as *const u8);
    // SAFETY: never run.
    unsafe { x.assume_init() }
}
/// 0x2f14860: interface only.
#[inline(never)]
pub fn body(raw: &RawFill) -> FillBody {
    let mut x = MaybeUninit::uninit();
    opaque(&raw const *raw as *const u8);
    opaque(x.as_mut_ptr() as *const u8);
    // SAFETY: never run.
    unsafe { x.assume_init() }
}

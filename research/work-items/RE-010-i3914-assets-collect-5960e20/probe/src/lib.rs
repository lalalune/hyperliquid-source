//! Probe for node 115 0x5960e20 (assets in-place collect, l1/src/perp_meta.rs). Names are invented; layouts
//! follow the observed offsets (see README.md). MIT licence.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Asset { pub name: String, pub _p: [u8;5], pub sz_decimals: u8, pub _q: [u8;2] }
pub struct Ctx { pub assets: Vec<Asset>, pub _pad: [u64; 7], pub dex: u64 }
#[derive(Clone, Copy)]
#[repr(C)] pub struct Src { pub asset: u64, pub ntl: i64, pub sz: i64, pub px: f64, pub leg: Leg, pub e: [u32;3] }
#[derive(Clone, Copy)]
pub enum Leg { A { b: u32, user: [u8;20] }, B { b: u32, user: [u8;20] } }
impl Leg { #[inline] pub fn user(&self) -> &[u8;20] { match self { Leg::A { user, .. } | Leg::B { user, .. } => user } } }
pub mod row { pub struct Row { pub coin: String, pub ntl: f64, pub sz: f64, pub px: f64, pub user: [u8;20] } }
pub use row::Row;
pub static POW10: [f64; 256] = {
    let mut t = [1.0f64; 256];
    let mut i = 1;
    while i < 256 { t[i] = t[i - 1] * 10.0; i += 1; }
    t
};
impl Ctx {
    #[inline]
    pub fn asset(&self, id: u64) -> Option<&Asset> {
        if id / 10000 != self.dex { return None; }
        self.assets.get((id % 10000) as usize)
    }
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn conv(v: std::vec::IntoIter<Src>, ctx: &Ctx) -> Vec<Row> {
    v.map(|Src { asset, ntl, sz, px, leg, .. }| {
        let coin = ctx.asset(asset).map(|a| a.name.clone()).unwrap_or_default();
        let sz = if sz == 0 { 0.0 } else { let d = POW10[ctx.asset(asset).unwrap().sz_decimals as usize]; sz as f64 / d };
        Row { coin, ntl: ntl as f64 / 1e6, sz, px: px, user: *leg.user() }
    }).collect()
}

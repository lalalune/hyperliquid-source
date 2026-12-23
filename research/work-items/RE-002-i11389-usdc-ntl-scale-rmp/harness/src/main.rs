//! RE-002 (11389), MIT: msgpack field writer for the clearinghouse key usdc_ntl_scale ([f64, 0] tuple struct).
use serde::{Serialize, Serializer};
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
#[derive(Serialize)]
pub struct UsdcNtlScaleSerde(pub f64, pub u64);
#[derive(Clone, Copy)]
pub struct UsdcNtlScale(pub f64);
impl Serialize for UsdcNtlScale {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { UsdcNtlScaleSerde(self.0, 0).serialize(s) }
}
#[derive(Serialize)]
pub struct Ch {
    pub halted: Vec<u32>,
    pub f1: Option<u64>, pub f2: Option<u64>, pub f3: Option<u64>, pub f4: Option<u64>, pub f5: Option<u64>, pub f6: Option<u64>,
    pub max_withdraw_leverage: u8,
    pub last_set_global_time: u64,
    pub lnsgt: u64,
    pub usdc_ntl_scale: UsdcNtlScale,
    pub isolated_external: Vec<(u32, f64)>,
    pub znfn: u64,
}
#[inline(never)]
fn write(c: &Ch) -> Vec<u8> { rmp_serde::to_vec_named(c).unwrap() }
fn main() {
    let n = std::env::args().count() as u64;
    let c = std::hint::black_box(Ch { halted: vec![n as u32], f1: Some(n), f2: None, f3: Some(n), f4: None, f5: Some(n), f6: None, max_withdraw_leverage: n as u8, last_set_global_time: n, lnsgt: n, usdc_ntl_scale: UsdcNtlScale(n as f64), isolated_external: vec![(1, 2.0)], znfn: n });
    std::hint::black_box(write(&c));
}

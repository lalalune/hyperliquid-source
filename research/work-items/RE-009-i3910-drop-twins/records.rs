// MIT. Route layout adapts RE-009-i3910-route-release-shape and
// RE-009-node115-loaded-evm-tables to the existing map probe.
use hl_resid_btmap::db::{Db, E3};
use node115_base::daily_liner::DailyLiner;
pub use owners::Hub;
use std::{collections::BTreeMap, sync::Arc};
pub struct Table(pub Vec<u8>, pub Arc<Db>, pub E3);
pub enum Writer {
    Disabled,
    Daily(DailyLiner),
    Pending,
}
pub struct Route<const N: usize> {
    pub table: Table,
    pub writer: Writer,
    pub pending: Option<BTreeMap<[u32; 4], [u32; N]>>,
}
pub struct Hashed<const N: usize> {
    pub route: Route<N>,
    pub hash: [u8; 2048],
    pub counters: [u64; 2],
}
#[repr(C)]
pub struct Current {
    pub a: Hashed<5>,
    pub b: Hashed<8>,
    pub c: Hashed<14>,
    pub hub: Arc<Hub>,
}
const _: () = assert!(size_of::<Current>() == 0x1b20);
pub fn roots() {
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<Hashed<5>> as *const ());
    black_box(drop_in_place::<Hashed<8>> as *const ());
    black_box(drop_in_place::<Hashed<14>> as *const ());
    black_box(drop_in_place::<Current> as *const ());
    black_box(drop_in_place::<DailyLiner> as *const ());
}

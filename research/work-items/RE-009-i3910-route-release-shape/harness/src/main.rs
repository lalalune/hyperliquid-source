#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod dbm {
    use std::{hint::black_box, sync::Arc};
    pub struct Db(pub Vec<u64>);
    impl Drop for Db {
        #[inline(never)]
        fn drop(&mut self) { black_box(&self.0); }
    }
    #[inline(never)]
    pub fn open() -> Arc<Db> { Arc::new(Db(black_box(vec![1]))) }
    #[inline(never)]
    pub fn release(a: Arc<Db>) { drop(black_box(a)) }
}
mod routes {
    use crate::dbm::Db;
    use node115_base::daily_liner::DailyLiner;
    use std::{collections::BTreeMap, hint::black_box, sync::Arc};
    pub struct Table {
        pub prefix: Vec<u8>,
        pub db: Arc<Db>,
        pub kind: u8,
    }
    pub struct Route<const N: usize> {
        pub table: Table,
        pub writer: Option<DailyLiner>,
        pub pending: Option<BTreeMap<[u32; 4], [u32; N]>>,
    }
    pub fn roots() {
        black_box(std::ptr::drop_in_place::<Route<5>> as *const ());
        black_box(std::ptr::drop_in_place::<Route<8>> as *const ());
        black_box(std::ptr::drop_in_place::<Route<4>> as *const ());
        black_box(std::ptr::drop_in_place::<Route<14>> as *const ());
        black_box(std::ptr::drop_in_place::<DailyLiner> as *const ());
    }
}
fn main() {
    routes::roots();
    let d = dbm::open();
    dbm::release(d.clone());
    let r: routes::Route<5> = routes::Route { table: routes::Table { prefix: vec![1], db: d, kind: 1 }, writer: None, pending: None };
    black_box(r.table.kind);
    drop(black_box(r));
}

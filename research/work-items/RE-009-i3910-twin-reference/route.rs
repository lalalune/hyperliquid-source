//! Compile-only layout experiment derived from the route-release-shape,
//! pending-tree-release and foundation-daily-cleanup probes.
#![allow(dead_code)]
use node115_rocksdb_checkpoint::OwnedDatabase;
use node115_base::{build_mode, latency_ema_projection, limited_display, registration, time, time_producer};
mod cadence;
mod daily_liner;
mod liner;
mod liner_date;
mod record_writer;
use daily_liner::DailyLiner;
use std::{collections::BTreeMap, fs::File, hint::black_box, io::{BufWriter, Error, Write}, ptr::drop_in_place, sync::Arc};
pub struct Table {
    pub prefix: Vec<u8>,
    pub db: Arc<OwnedDatabase>,
    pub kind: u8,
}
pub enum Writer {
    Disabled,
    Daily(DailyLiner),
    Pending,
}
type Pending<const N: usize> = BTreeMap<[u32; N], [u32; 4]>;
pub struct Route<const N: usize> {
    pub table: Table,
    pub writer: Writer,
    pub pending: Option<Pending<N>>,
}
#[inline(never)]
fn release<const N: usize>(pending: Option<Pending<N>>) {
    drop(pending);
}
#[inline(never)]
fn exercise<const N: usize>() {
    black_box(drop_in_place::<Route<N>> as *const ());
    release::<N>(black_box(None));
    for count in [0, 1, 11, 12, 1024] {
        let mut tree = Pending::new();
        for i in 0..count {
            assert!(tree.insert([i; N], [i; 4]).is_none());
        }
        assert_eq!(tree.len(), count as usize);
        if count > 0 {
            assert_eq!(tree.insert([0; N], [count; 4]), Some([0; 4]));
        }
        release(black_box(Some(tree)));
    }
    black_box(drop::<Pending<N>> as fn(_))(Pending::new());
}
pub fn roots() {
    exercise::<4>();
    exercise::<8>();
    exercise::<14>();
    black_box(drop_in_place::<DailyLiner> as *const ());
    black_box(drop_in_place::<registration::Registration> as *const ());
    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(drop_in_place::<Error> as *const ());
    black_box(liner::Liner::writer as *const ());
    black_box(BufWriter::<File>::flush as *const ());
}
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    roots();
}

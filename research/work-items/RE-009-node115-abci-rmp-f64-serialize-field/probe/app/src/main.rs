use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct V(u64);
impl Serialize for V {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(black_box(self.0))
    }
}

#[inline(never)]
fn save(v: &V, p: &str) -> anyhow::Result<()> {
    fu::write_value(v, p)
}

#[inline(never)]
fn other(a: u64, b: &str) -> anyhow::Error {
    anyhow::anyhow!("other {a} {b}")
}

#[inline(never)]
fn save2(v: &V, p: &str) -> anyhow::Result<()> {
    fu::write_value(v, p)
}

#[derive(Serialize)]
pub struct BucketGuard {
    last_bucket: u64,
    bucket_millis: std::num::NonZeroU64,
}

#[inline(never)]
fn save_guard(g: &BucketGuard, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px {
    open_px: f64,
    close_px: f64,
    high_px: f64,
    low_px: f64,
    mark_px: f64,
    oracle_px: f64,
}

#[inline(never)]
fn save_px(g: &Px, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px0 {
    entry_px: f64,
    exit_px: f64,
    high_px: f64,
    low_px: f64,
    mark_px: f64,
    last_px: f64,
}

#[inline(never)]
fn save_px0(g: &Px0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px1 {
    bid_px: f64,
    ask_px: f64,
    high_px: f64,
    low_px: f64,
    mark_px: f64,
    settle_price: f64,
}

#[inline(never)]
fn save_px1(g: &Px1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px2 {
    funding: f64,
    premium: f64,
    high_px: f64,
    low_px: f64,
    mark_px: f64,
    index_px_value: f64,
}

#[inline(never)]
fn save_px2(g: &Px2, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

fn main() {
    black_box(save_px0 as fn(&Px0, &str) -> anyhow::Result<()>);
    black_box(save_px1 as fn(&Px1, &str) -> anyhow::Result<()>);
    black_box(save_px2 as fn(&Px2, &str) -> anyhow::Result<()>);
    black_box(save_px as fn(&Px, &str) -> anyhow::Result<()>);
    black_box(save_guard as fn(&BucketGuard, &str) -> anyhow::Result<()>);
    black_box(save2 as fn(&V, &str) -> anyhow::Result<()>);
    black_box(other as fn(u64, &str) -> anyhow::Error);
    black_box(save as fn(&V, &str) -> anyhow::Result<()>);
}

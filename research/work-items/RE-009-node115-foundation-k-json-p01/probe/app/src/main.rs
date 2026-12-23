use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
pub enum K {
    #[serde(rename = "lrch")]
    Lrch,
    #[serde(rename = "vs")]
    Vs,
    #[serde(rename = "hb")]
    Hb,
    #[serde(rename = "hbm")]
    Hbm,
}

/// Build device: a Display value written with collect_str. Its adapter is a second caller of
/// serde_json format_escaped_str_contents, which then stays out of line as in #115.
pub struct D(u64);
impl Serialize for D {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&black_box(self.0))
    }
}

#[inline(never)]
fn save_k(v: &K, p: &str) -> anyhow::Result<()> {
    fu::write_value(v, p)
}

#[inline(never)]
fn save_s(v: &String, p: &str) -> anyhow::Result<()> {
    fu::write_value(v, p)
}

#[inline(never)]
fn save_d(v: &D, p: &str) -> anyhow::Result<()> {
    fu::write_value(v, p)
}

fn main() {
    black_box(save_k as fn(&K, &str) -> anyhow::Result<()>);
    black_box(save_s as fn(&String, &str) -> anyhow::Result<()>);
    black_box(save_d as fn(&D, &str) -> anyhow::Result<()>);
}

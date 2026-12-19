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

#[inline(never)]
fn save_k(v: &K, p: &str) -> anyhow::Result<()> {
    fu::write_value(v, p)
}

#[inline(never)]
fn save_unit(p: &str) -> anyhow::Result<()> {
    fu::write_value(&(), p)
}

fn main() {
    black_box(save_k as fn(&K, &str) -> anyhow::Result<()>);
    black_box(save_unit as fn(&str) -> anyhow::Result<()>);
    black_box(save2 as fn(&V, &str) -> anyhow::Result<()>);
    black_box(other as fn(u64, &str) -> anyhow::Error);
    black_box(save as fn(&V, &str) -> anyhow::Result<()>);
}

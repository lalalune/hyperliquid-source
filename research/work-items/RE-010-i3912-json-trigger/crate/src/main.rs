use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static GA: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn decimal(value: u64) -> String {
    assert!(value <= i64::MAX as u64, "decimal overflow");
    let text = format!("{}.{:08}", value / 100_000_000, value % 100_000_000);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Tpsl { Tp, Sl }

#[derive(Clone, Copy, Serialize)]
#[serde(into = "TriggerWireSerde")]
pub struct Trigger { pub is_market: bool, pub trigger_px: u64, pub tpsl: Tpsl }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TriggerWireSerde { pub is_market: bool, pub trigger_px: String, pub tpsl: Tpsl }

impl From<Trigger> for TriggerWireSerde {
    fn from(t: Trigger) -> Self {
        let Trigger { is_market, trigger_px, tpsl } = t; Self { is_market, tpsl, trigger_px: decimal(trigger_px) }
    }
}

#[derive(Serialize)]
pub struct A { a: bool, b: String, c: Tpsl }
#[derive(Serialize)]
pub struct B { x: String, y: bool }
#[derive(Serialize)]
pub struct C { k: Tpsl, z: bool, q: String }

#[inline(never)]
fn emit<T: Serialize>(v: T) {
    let v = black_box(v);
    let _ = black_box(serde_json::to_vec(&v));
}
fn main() {
    let t = Trigger { is_market: true, trigger_px: 1, tpsl: Tpsl::Sl };
    emit(vec![t.clone()]);
    emit(Some(t.clone()));
    emit(vec![(1u32, t)]);
    emit(vec![A { a: true, b: String::new(), c: Tpsl::Tp }]);
    emit(vec![B { x: String::new(), y: true }]);
    emit(vec![C { k: Tpsl::Tp, z: true, q: String::new() }]);
}

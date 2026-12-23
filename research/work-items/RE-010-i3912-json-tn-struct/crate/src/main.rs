use serde::Serialize;
use std::hint::black_box;
fn z32(v: &u32) -> bool { *v == 0 }
fn z64(v: &u64) -> bool { *v == 0 }
#[derive(Serialize)]
pub struct V {
    #[serde(skip_serializing_if = "z32")]
    t: u32,
    #[serde(skip_serializing_if = "z64")]
    n: u64,
}
#[inline(never)]
fn emit<T: Serialize>(v: T) {
    let v = black_box(v);
    let _ = black_box(serde_json::to_vec_pretty(&v));
    let _ = black_box(serde_json::to_vec(&v));
}
fn main() {
    emit(vec![V { t: 1, n: 2 }]);
    emit(vec![(1u64, V { t: 1, n: 2 })]);
    emit(vec![(1u32, V { t: 1, n: 2 })]);
    emit(Some(V { t: 1, n: 2 }));
    emit(vec![(1u16, V { t: 1, n: 2 })]);
    emit(vec![(1u8, V { t: 1, n: 2 })]);
    emit(std::collections::BTreeMap::<u32, u64>::new());
    emit(std::collections::BTreeMap::<String, u32>::new());
}

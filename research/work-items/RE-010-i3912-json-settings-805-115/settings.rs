use serde::Deserialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
pub struct Un<T>(pub T);
#[inline(never)]
fn read<'a, T: Deserialize<'a>>(s: &'a str) {
    let _ = std::hint::black_box(serde_json::from_str::<(T, T)>(s));
    let _ = std::hint::black_box(serde_json::from_str::<Option<T>>(s));
    let _ = std::hint::black_box(serde_json::from_str::<Vec<T>>(s));
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TwapSettings {
    E,
    N,
    T,
    M(Un<u64>),
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrailingStopSettings {
    E,
    N,
    T,
    M(Un<u64>),
}
#[derive(Deserialize)]
pub struct OrderExecutionSettings {
    pub twap: TwapSettings,
    pub trailing: TrailingStopSettings,
}
fn main() {
    let s = std::hint::black_box("test");
    read::<usize>(s);
    read::<u64>(s);
    read::<()>(s);
    read::<TwapSettings>(s);
    read::<OrderExecutionSettings>(s);
    read::<TrailingStopSettings>(s);
}

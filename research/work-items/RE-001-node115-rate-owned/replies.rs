use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
pub struct Time(chrono::NaiveDateTime);
#[derive(Serialize)]
pub struct TimeValue<T> {
    t: Time,
    v: T,
}
type Buffer = rmp_serde::Serializer<Vec<u8>>;
fn dynamic(k: &'static str, v: &Time, s: &mut Buffer) -> Result<(), rmp_serde::encode::Error> {
    serde::Serializer::serialize_newtype_struct(s, k, &v.0)
}
fn main() {
    use std::hint::black_box as keep;
    keep(TimeValue::<f64>::serialize::<&mut Buffer> as *const ());
    keep(dynamic as fn(_, _, _) -> _);
    keep(rmp_serde::to_vec_named::<TimeValue<f64>> as *const ());
}

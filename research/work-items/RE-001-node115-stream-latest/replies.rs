use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Time(chrono::NaiveDateTime);
#[inline(never)]
fn timed<S: serde::Serializer>(
    s: S,
    key: &'static str,
    t: &chrono::NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(key, t)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        timed(s, "Time", &self.0)
    }
}
#[derive(Serialize)]
pub struct TimeValue<T> {
    t: Time,
    v: T,
}
type Buffer<'a> = &'a mut rmp_serde::Serializer<Vec<u8>>;
#[derive(Serialize)]
pub struct Px(u64);
fn main() {
    use std::hint::black_box as keep;
    keep(rmp_serde::to_vec_named::<TimeValue<f64>> as *const ());
    keep(TimeValue::<Px>::serialize::<Buffer> as *const ());
    keep(timed::<Buffer> as *const ());
    keep(rmp_serde::to_vec_named::<Dynamic> as *const ());
}
struct Dynamic(&'static str, Time);
impl Serialize for Dynamic {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        timed(s, self.0, &(self.1).0)
    }
}

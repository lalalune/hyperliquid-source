#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct BinaryHash([u8; 32]);
impl Serialize for BinaryHash {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 66], &self.0, s)
    }
}
#[derive(Serialize)]
pub struct VisorTimeLock {
    seen_time: NaiveDateTime,
    binary_hash: BinaryHash,
    socially_verified: bool,
    quorum_verified: bool,
}
type Json<'a> =
    &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
#[derive(Serialize)]
pub struct Flags {
    flag: bool,
    other: bool,
    next: bool,
}
fn main() {
    use std::hint::black_box as keep;
    keep(VisorTimeLock::serialize::<Json> as *const ());
    keep(Flags::serialize::<Json> as *const ());
}

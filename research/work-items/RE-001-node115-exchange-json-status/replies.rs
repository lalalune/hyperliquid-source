#![forbid(unsafe_code)]
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TwapStatus {
    Running {
        #[serde(rename = "twapId")]
        twap_id: u64,
    },
    Error(String),
}
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CancelStatus {
    Success,
    Error(String),
}
type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;

struct Displayed(u64);
impl Serialize for Displayed {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
fn main() {
    use std::hint::black_box as keep;
    keep(TwapStatus::serialize::<Json> as *const ());
    keep(CancelStatus::serialize::<Json> as *const ());
    keep(serde_json::to_vec::<Displayed> as fn(&_) -> _);
    keep(serde_json::to_vec_pretty::<Displayed> as fn(&_) -> _);
    keep(Vec::<u8>::reserve as fn(&mut _, usize));
    keep(Vec::<u64>::reserve as fn(&mut _, usize));
}

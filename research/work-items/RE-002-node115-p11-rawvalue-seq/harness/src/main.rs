// MIT. jsonrpsee-style batch parse: serde_json::from_str::<Vec<&RawValue>> plus a request struct and a single RawValue.
use serde_json::value::RawValue;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(serde::Deserialize)]
pub struct Req<'a> {
    pub method: &'a str,
    #[serde(borrow)]
    pub params: Option<&'a RawValue>,
    #[serde(borrow)]
    pub id: &'a RawValue,
}

fn main() {
    let s: &str = black_box("[1,2]");
    let v: Result<Vec<&RawValue>, _> = serde_json::from_str(s);
    black_box(&v);
    let r: Result<Req, _> = serde_json::from_str(black_box(s));
    black_box(&r.is_ok());
    let o: Result<&RawValue, _> = serde_json::from_str(black_box(s));
    black_box(&o);
    black_box(house::append as *const ());
}

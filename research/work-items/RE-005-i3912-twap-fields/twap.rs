#[derive(Deserialize)]
pub struct TwapWireSerde {
    #[serde(alias = "asset")]
    pub a: u32,
    #[serde(alias = "isBuy")]
    pub b: bool,
    #[serde(alias = "sz")]
    pub s: String,
    #[serde(alias = "reduceOnly")]
    pub r: bool,
    #[serde(alias = "minutes")]
    pub m: u64,
    #[serde(alias = "randomize")]
    pub t: bool,
}
use serde::{__private229::de::ContentDeserializer, Deserialize};

type Reader<E> = fn(ContentDeserializer<'static, E>) -> Result<TwapWireSerde, E>;

fn main() {
    std::hint::black_box((
        TwapWireSerde::deserialize as Reader<serde_json::Error>,
        TwapWireSerde::deserialize as Reader<rmp_serde::decode::Error>,
    ));
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

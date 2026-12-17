mod galloc {
    use tikv_jemallocator::Jemalloc;
    #[global_allocator]
    static GLOBAL: Jemalloc = Jemalloc;
}
use model::Error;
#[no_mangle]
pub static JSON: fn(Error) -> serde_json::Error = serde::de::Error::custom;
#[no_mangle]
pub static RMP: fn(Error) -> rmp_serde::decode::Error = serde::de::Error::custom;

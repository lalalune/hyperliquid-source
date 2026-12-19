#![allow(dead_code)]
#[path = "../../../src/node115-base/src/cadence.rs"]
pub mod cadence;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Spec(pub String, pub u8);
impl Spec {
    #[track_caller]
    #[inline(never)]
    pub fn wait(&self) -> anyhow::Result<()> {
        std::hint::black_box((self, std::panic::Location::caller()));
        std::hint::black_box(Ok(()))
    }
}

/// Stand-in for 0x1562670 (only the call boundary is compared).
#[inline(never)]
pub fn address_text() -> String {
    std::hint::black_box(String::from("127.0.0.1"))
}

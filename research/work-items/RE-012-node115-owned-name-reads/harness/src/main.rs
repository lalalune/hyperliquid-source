//! MIT. Read closures of the info server that own a DEX name, under the profiled lock. #115 closures at
//! 0x2a44610 (perpDexLimits), 0x2a48550 (perpAnnotation) and 0x2a54310 (meta by DEX name).
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// The lock read path of the six closures in RE-012-info-profiled-reply-reads-115, unchanged.
#[path = "../../../RE-012-info-profiled-reply-reads-115/harness/src/lock.rs"]
pub mod lock;
pub mod model;
pub mod reads;
fn main() {
    reads::keep();
}

//! Stand-in for the static configuration: only the directory field matters.
use std::sync::LazyLock;
#[repr(C)]
pub struct StaticConfig {
    pub a: String,
    pub dir: String,
    pub b: String,
    pub c: u64,
}
pub static STATIC_CONFIG: LazyLock<StaticConfig> = LazyLock::new(read);
#[inline(never)]
fn read() -> StaticConfig { std::hint::black_box(None).unwrap() }

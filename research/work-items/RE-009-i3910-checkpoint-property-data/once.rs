// Only the size and home offset constrain this LazyLock layout probe.
use std::sync::LazyLock;

#[repr(C)]
pub struct Config {
    pub first: String,
    pub home: String,
    pub extra: [u64; 4],
}

const _: () = assert!(size_of::<Config>() == 80 && std::mem::offset_of!(Config, home) == 24);

#[unsafe(no_mangle)]
pub fn home(config: &'static LazyLock<Config>) -> &'static str {
    config.home.as_str()
}
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

pub struct Dir(pub String);
unsafe extern "Rust" {
    static STATIC_CONFIG: LazyLock<Config>;
}

#[inline(never)]
fn fast_dir() -> Dir {
    Dir(format!("{}/evm_db_hub_fast", format!("{}/hyperliquid_data", unsafe { &*STATIC_CONFIG }.home)))
}

#[inline(never)]
fn slow_dir() -> Dir {
    Dir(format!("{}/evm_db_hub_slow", format!("{}/hyperliquid_data", unsafe { &*STATIC_CONFIG }.home)))
}
pub fn choose(fast: bool) -> Dir {
    if fast { fast_dir() } else { slow_dir() }
}

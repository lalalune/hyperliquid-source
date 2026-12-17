#![forbid(unsafe_code)]
//! Clean-room model of node #115 function 0x38dbd80 (called by the restore loader 0x3c12800).
//! Names are local. The ELF fixes: the LazyLock static (0x50-byte value, Once at +0x50, String at +0x18),
//! the "abci_state" -> "rmp" / otherwise "json" choice, the "{}.{}" and "{}/hyperliquid_data/{}" templates,
//! the Display implementations used, and the jemalloc sized free.
use std::sync::LazyLock;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Only the size (0x50) and the String at +0x18 are bound. The other words are placeholders.
#[repr(C)]
pub struct Env {
    pub head: [u64; 3],
    pub home: String,
    pub tail: [u64; 4],
}

fn init_env() -> Env {
    Env { head: [0; 3], home: std::env::var("HOME").unwrap(), tail: [0; 4] }
}

pub static ENV: LazyLock<Env> = LazyLock::new(init_env);

pub fn data_path(tag: &&str) -> String {
    let env = &*ENV;
    let ext = if *tag == "abci_state" { "rmp" } else { "json" };
    let file = format!("{}.{}", *tag, ext);
    format!("{}/hyperliquid_data/{}", env.home, file)
}

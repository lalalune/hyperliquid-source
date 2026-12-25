//! File-backed initial state at the two LazyLock<String> addresses reached by
//! Storage, and the slot journal's alternate-hex formatting template.
#![allow(dead_code)]

mod program {
    include!("../RE-009-node115-abci-program-label/probe.rs");

    #[used]
    pub static PROGRAM: std::sync::LazyLock<String> = std::sync::LazyLock::new(name);
}

#[path = "../../../src/node115-base/src/build_mode.rs"]
mod build_mode;

#[unsafe(no_mangle)]
pub fn storage_cache_inputs() -> (&'static str, &'static str) {
    (&program::PROGRAM, build_mode::cached_arguments())
}

fn journal_hex(out: &mut impl std::fmt::Write, slot: u64) -> std::fmt::Result {
    write!(out, "{slot:#x}")
}

#[unsafe(no_mangle)]
pub fn write_slot(out: &mut String, slot: u64) -> std::fmt::Result {
    journal_hex(out, slot)
}

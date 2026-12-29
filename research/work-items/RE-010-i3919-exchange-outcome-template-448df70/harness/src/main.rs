#![forbid(unsafe_code)]
#![allow(dead_code)]

use node115_base::l1_map::L1Map;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Clean-room layout stand-in for node #115's 418-variant `DexError`
/// (`0x70` bytes, 16-byte aligned, static-message tag `0x191`, `Result::Ok` tag `0x1a2`).
#[repr(u16)]
pub enum DexError {
    Message(String) = 0,
    Pair(String, String) = 2,
    Detailed(String, Vec<u64>, String) = 16,
    Boxed(Box<DexError>) = 0x100,
    Wide(String, String, String, String) = 0x101,
    Wide128(u128) = 0x102,
    Opaque(outcome_template_ext::OpaqueDrop) = 0x103,
    Msg(&'static str) = 0x191,
    NoEntry = 0x19d,
    NoTable = 0x19e,
    Last = 0x1a1,
}

mod tpl;

fn main() {
    black_box(
        tpl::question
            as fn(
                &L1Map<String, tpl::Template>,
                &tpl::Args,
                &[tpl::Args],
                &u64,
            ) -> Result<tpl::QuestionBuilt, DexError>,
    );
    black_box(
        tpl::register_template
            as fn(&mut L1Map<String, tpl::Template>, String, tpl::Template) -> Result<(), DexError>,
    );
    black_box(
        tpl::named
            as fn(
                &L1Map<String, tpl::Template>,
                &tpl::Args,
                &String,
                &u64,
            ) -> Result<tpl::Built, DexError>,
    );
    black_box(
        tpl::check_new_ids
            as fn(&L1Map<String, tpl::Template>, &[&String]) -> Result<(), DexError>,
    );
    black_box(tpl::check_keywords as fn(&tpl::Template) -> Result<(), DexError>);
}

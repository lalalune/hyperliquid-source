//! Clean-room model of the named outcome template check at node 115 0x448e650 (MIT).
//! Type, field and function names are stand-ins; offsets, widths, strings and control flow are evidenced.
#![forbid(unsafe_code)]
use node115_base::l1_map::L1Map;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// u16-tagged 0x70-byte error, align 16. Ok takes the next free tag, 0x1a2. The payload variants give the
/// type its size, alignment and out-of-line drop glue (node 115 calls it at 0x44e0810); 0x191 carries a message.
#[repr(u16)]
pub enum DexError {
    Message(String) = 0,
    Pair(String, String) = 2,
    Detailed(String, Vec<u64>, String) = 16,
    Boxed(Box<DexError>) = 0x100,
    Wide(String, String, String, String) = 0x101,
    Wide128(u128) = 0x102,
    Msg(&'static str) = 0x191,
    NoEntry = 0x19d,
    NoTable = 0x19e,
    Last = 0x1a1,
}

mod tpl;

fn main() {
    black_box(tpl::named as fn(&L1Map<String, tpl::Template>, &tpl::Args, &String, &u64) -> Result<tpl::Built, DexError>);
}

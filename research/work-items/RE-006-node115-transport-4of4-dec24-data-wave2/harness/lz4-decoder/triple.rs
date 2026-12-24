//! Offline clean-room rebuild of the 11 call-graph-linked decompress_lz4 error
//! and LimitedDisplay<&usize> helpers in the node #115 net_utils 0x476*..0x477* CGU.

use anyhow::{anyhow, Result};
use node115_base::limited_display::LimitedDisplay;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn decompress_lz4(buf: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let (uncompressed_size, rest) = lz4_flex::block::uncompressed_size(buf)?;
    if uncompressed_size > max_len {
        return Err(anyhow::Error::msg(format!(
            "{} @@ [buf.len(): {:?}] @ [uncompressed_size: {:?}] @ [max_len: {:?}]",
            LimitedDisplay(format_args!("lz4 bytes over limit")),
            LimitedDisplay(&buf.len()),
            LimitedDisplay(&uncompressed_size),
            LimitedDisplay(&max_len),
        )));
    }
    lz4_flex::block::decompress(rest, uncompressed_size)
        .map_err(|e| anyhow!("decompress_lz4 failure: {e}"))
}

fn main() {
    std::hint::black_box((<[u64]>::sort_unstable as *const (), <[u32]>::sort_unstable as *const (), <[usize]>::sort_unstable as *const (),));
    std::hint::black_box(lz4_flex::block::compress_prepend_size as *const ());
    std::hint::black_box(decompress_lz4 as *const ());
}

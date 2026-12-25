//! Layout-equivalent probes for small rust-alloc monomorphizations in node 115 (project-authored, MIT).
//! Each stand-in type has the size and alignment read from the target body; the real element type is named
//! in build.py PROBES only where a caller chain identifies it.
use std::collections::VecDeque;

/// 62-byte row, align 1 (shrink_to Guard drop 0x57be970: element stride 62 from the shl 6 / sub 2x multiplies).
pub struct Row62(pub [u8; 62]);

#[unsafe(no_mangle)]
pub fn probe_row62_shrink_to(v: &mut VecDeque<Row62>, n: usize) {
    v.shrink_to(n)
}

//! Registry lookup stand-in (indexmap get_index_of in its own codegen unit).
use crate::link4::Reg;
use std::hint::black_box;

#[inline(never)]
pub(crate) fn get_index_of(reg: &Reg, key: &[u8; 20]) -> Option<usize> {
    black_box((reg, key));
    black_box(if reg.0[0] == 1 { Some(2) } else { None })
}

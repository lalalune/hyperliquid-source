//! Declarations only: the harness is compiled and compared, never linked into a runnable program.
#![no_std]
pub type Buffer = [u64; 25];
extern "C" {
    #[link_name = "KECCAK_ASM_SHA3_absorb"]
    pub fn SHA3_absorb(a: *mut Buffer, inp: *const u8, len: usize, r: usize) -> usize;
    #[link_name = "KECCAK_ASM_SHA3_squeeze"]
    pub fn SHA3_squeeze(a: *mut Buffer, out: *mut u8, len: usize, r: usize);
}
#[inline(always)]
pub fn sha3_absorb(a: &mut Buffer, inp: &[u8], r: usize) -> usize { unsafe { SHA3_absorb(a, inp.as_ptr(), inp.len(), r) } }
#[inline(always)]
pub fn sha3_squeeze(a: &mut Buffer, out: &mut [u8], r: usize) { unsafe { SHA3_squeeze(a, out.as_mut_ptr(), out.len(), r) } }
pub const IMPL: &str = "declarations";

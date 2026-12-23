#![no_std]
extern crate self as sha3_asm;
pub type Buffer = [u64; 25];
extern "C" {
    #[link_name = "KECCAK_ASM_SHA3_absorb"]
    pub fn SHA3_absorb(state: *mut Buffer, data: *const u8, len: usize, rate: usize) -> usize;
    #[link_name = "KECCAK_ASM_SHA3_squeeze"]
    pub fn SHA3_squeeze(state: *mut Buffer, out: *mut u8, len: usize, rate: usize);
}
mod state;
#[inline(always)]
unsafe fn hash(data: *const u8, len: usize) -> [u8; 32] {
    let mut state = state::Sha3State::<256, 1>::new();
    state.update(data, len);
    let mut out = core::mem::MaybeUninit::uninit();
    state.finalize(out.as_mut_ptr() as *mut u8);
    out.assume_init()
}
#[no_mangle]
pub unsafe fn short(data: *const u8) -> [u8; 32] {
    hash(data.add(1), *data as usize)
}
#[no_mangle]
pub unsafe fn slice(data: &[u8]) -> [u8; 32] {
    hash(data.as_ptr(), data.len())
}
#[no_mangle]
pub unsafe fn words(data: &[usize; 3]) -> [u8; 32] {
    hash(data[1] as *const u8, data[2])
}

extern crate alloc;
#[no_mangle]
pub fn vec_ref(data: &alloc::vec::Vec<u8>) -> [u8; 32] {
    unsafe { hash(data.as_ptr(), data.len()) }
}

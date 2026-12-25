#![no_std]
extern crate alloc;
extern crate self as sha3_asm;
pub type Buffer = [u64; 25];

extern "C" {
    #[link_name = "KECCAK_ASM_SHA3_absorb"]
    pub fn SHA3_absorb(s: *mut Buffer, p: *const u8, n: usize, rate: usize) -> usize;
    #[link_name = "KECCAK_ASM_SHA3_squeeze"]
    pub fn SHA3_squeeze(s: *mut Buffer, out: *mut u8, n: usize, rate: usize);
}
mod state;

pub struct Owned(core::mem::ManuallyDrop<alloc::vec::Vec<u8>>);
extern "C" {
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}
impl Drop for Owned {
    fn drop(&mut self) {
        let n = self.0.capacity();
        if n != 0 {
            unsafe { _rjem_sdallocx(self.0.as_mut_ptr(), n, 0) }
        }
    }
}
#[no_mangle]
pub fn owned(storage: Owned) -> [u8; 32] {
    let bytes = &storage.0;
    let (ptr, len) = (bytes.as_ptr(), bytes.len());
    let mut sponge = state::Sha3State::<256, 1>::new();
    let mut digest = core::mem::MaybeUninit::<[u8; 32]>::uninit();
    unsafe {
        sponge.update(ptr, len);
        sponge.finalize(digest.as_mut_ptr().cast());
        digest.assume_init()
    }
}

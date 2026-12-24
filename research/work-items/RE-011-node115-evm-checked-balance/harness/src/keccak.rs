//! MIT. Keccak-256 over the two assembly entry points that the node imports.
use std::mem::MaybeUninit;

extern "C" {
    fn KECCAK_ASM_SHA3_absorb(state: *mut [u64; 25], data: *const u8, len: usize, rate: usize) -> usize;
    fn KECCAK_ASM_SHA3_squeeze(state: *mut [u64; 25], out: *mut u8, len: usize, rate: usize);
}
const RATE: usize = 136;

struct Sponge {
    state: [u64; 25],
    used: usize,
    buf: [MaybeUninit<u8>; 168],
}
impl Sponge {
    #[inline(always)]
    fn new() -> Self {
        // SAFETY: an array of `MaybeUninit` needs no initialization.
        Self { state: [0; 25], used: 0, buf: unsafe { MaybeUninit::uninit().assume_init() } }
    }
    #[inline(always)]
    fn buf(&mut self) -> *mut u8 {
        self.buf.as_mut_ptr().cast()
    }
    /// Append `len` bytes, absorbing each full block.
    #[inline]
    unsafe fn update(&mut self, mut data: *const u8, mut len: usize) {
        if len == 0 {
            return;
        }
        let used = self.used;
        if used != 0 {
            let room = RATE - used;
            if len < room {
                std::ptr::copy_nonoverlapping(data, self.buf().add(used), len);
                self.used += len;
                return;
            }
            std::ptr::copy_nonoverlapping(data, self.buf().add(used), room);
            data = data.add(room);
            len -= room;
            KECCAK_ASM_SHA3_absorb(&mut self.state, self.buf.as_ptr().cast(), RATE, RATE);
            self.used = 0;
        }
        let rest = if len >= RATE { KECCAK_ASM_SHA3_absorb(&mut self.state, data, len, RATE) } else { len };
        if rest > 0 {
            std::ptr::copy_nonoverlapping(data.add(len).sub(rest), self.buf(), rest);
            self.used = rest;
        }
    }
    #[inline]
    unsafe fn finalize(&mut self, out: *mut u8) {
        let used = self.used;
        std::ptr::write_bytes(self.buf().add(used), 0, RATE - used);
        *self.buf().add(used) = 1;
        *self.buf().add(RATE - 1) |= 0x80;
        KECCAK_ASM_SHA3_absorb(&mut self.state, self.buf.as_ptr().cast(), RATE, RATE);
        KECCAK_ASM_SHA3_squeeze(&mut self.state, out, 32, RATE);
    }
}

#[inline]
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut out = MaybeUninit::<[u8; 32]>::uninit();
    // SAFETY: `data` is readable for its length and `finalize` writes all 32 bytes.
    unsafe {
        let mut sponge = Sponge::new();
        sponge.update(data.as_ptr(), data.len());
        sponge.finalize(out.as_mut_ptr().cast());
        out.assume_init()
    }
}

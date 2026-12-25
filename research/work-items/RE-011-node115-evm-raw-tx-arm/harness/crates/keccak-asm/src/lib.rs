//! MIT. Stand-in with the part of the `keccak-asm` 0.1 interface that alloy-primitives uses. Block buffering is written
//! out at about the size of the real crate: `keccak256` must be too large to inline into its callers, as in the node,
//! and `keccak256_impl` small enough to be imported into it. The permutation functions are undefined external symbols;
//! nothing here is compared.

use core::mem::MaybeUninit;

const RATE: usize = 136;

extern "C" {
    fn standin_keccak_absorb(state: *mut u64, data: *const u8, len: usize, rate: usize) -> usize;
    fn standin_keccak_squeeze(state: *mut u64, out: *mut u8, len: usize, rate: usize);
}

#[derive(Clone)]
pub struct Keccak256 {
    state: [u64; 25],
    used: usize,
    block: MaybeUninit<[u8; RATE]>,
}

impl Keccak256 {
    #[inline]
    fn block(&mut self) -> *mut u8 {
        self.block.as_mut_ptr().cast()
    }

    /// Absorbs whole blocks and keeps the unabsorbed tail.
    #[inline]
    fn absorb(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        // SAFETY: `used` is below RATE between calls, and the absorber returns a tail shorter than one block.
        unsafe {
            if self.used != 0 {
                let take = data.len().min(RATE - self.used);
                let at = self.used;
                self.block().add(at).copy_from_nonoverlapping(data.as_ptr(), take);
                self.used += take;
                if self.used < RATE {
                    return;
                }
                data = data.get_unchecked(take..);
                let block = self.block();
                standin_keccak_absorb(self.state.as_mut_ptr(), block, RATE, RATE);
                self.used = 0;
            }
            let mut tail = data.len();
            if tail >= RATE {
                tail = standin_keccak_absorb(self.state.as_mut_ptr(), data.as_ptr(), tail, RATE);
            }
            if tail > 0 {
                self.block().copy_from_nonoverlapping(data.as_ptr().add(data.len()).sub(tail), tail);
                self.used = tail;
            }
        }
    }

    /// Pads the last block and writes the digest.
    #[inline]
    fn finish(&mut self, out: *mut u8) {
        let used = self.used;
        // SAFETY: `used` is below RATE, so every write stays inside the block.
        unsafe {
            let block = self.block();
            block.add(used).write_bytes(0, RATE - used);
            *block.add(used) = 1;
            *block.add(RATE - 1) |= 0x80;
            standin_keccak_absorb(self.state.as_mut_ptr(), block, RATE, RATE);
            standin_keccak_squeeze(self.state.as_mut_ptr(), out, 32, RATE);
        }
    }
}

pub trait Digest: Sized {
    fn new() -> Self;
    fn update(&mut self, data: impl AsRef<[u8]>);
    fn finalize_into(self, out: &mut [u8; 32]);
    fn digest(data: impl AsRef<[u8]>) -> [u8; 32];
}

impl Digest for Keccak256 {
    #[inline]
    fn new() -> Self {
        Self { state: [0; 25], used: 0, block: MaybeUninit::uninit() }
    }

    #[inline]
    fn update(&mut self, data: impl AsRef<[u8]>) {
        self.absorb(data.as_ref());
    }

    #[inline]
    fn finalize_into(mut self, out: &mut [u8; 32]) {
        self.finish(out.as_mut_ptr());
    }

    fn digest(data: impl AsRef<[u8]>) -> [u8; 32] {
        let mut hasher = Self::new();
        let mut out = MaybeUninit::<[u8; 32]>::uninit();
        hasher.absorb(data.as_ref());
        hasher.finish(out.as_mut_ptr().cast());
        // SAFETY: `finish` writes all 32 bytes.
        unsafe { out.assume_init() }
    }
}

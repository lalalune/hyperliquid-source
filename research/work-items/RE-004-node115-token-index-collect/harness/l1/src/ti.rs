//! RE-004 clean-room model of node 115 FDE 0x5b7c5a0 (Vec<usize>::from_iter of a filtered index range).
//! Names are placeholders; only the layout and control flow are taken from the target bytes.
use std::hint::black_box;

/// 32-byte token record; the filter reads the second word (offset 8).
#[repr(C)]
pub struct Tok { pub id: u64, pub key: u64, pub rest: [u64; 2] }

pub struct Toks { pub toks: Vec<Tok> }

impl Toks {
    /// Shared bounds-checked accessor (target Location: l1/src/spot_meta.rs:590:25).
    pub fn tok(&self, i: usize) -> &Tok { &self.toks[i] }

    /// Indices in a..b whose token key equals key, collected into a Vec.
    #[inline(never)]
    pub fn indices_with_key(&self, key: &u64, a: usize, b: usize) -> Vec<usize> {
        (a..b).filter(|&i| self.tok(i).key == *key).collect()
    }
}

pub fn anchor_ti(t: &Toks) {
    black_box(t.indices_with_key(&black_box(3), black_box(1), black_box(9)));
}

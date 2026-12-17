#![forbid(unsafe_code)]
use std::cell::Cell;
use std::collections::BTreeSet;

type Address = [u8; 20];

#[repr(C)]
pub struct Spot {
    pub pairs: Vec<[usize; 4]>,
    pub opaque: Cell<()>,
    pub tokens: Vec<Token>,
}

#[repr(C)]
pub struct Token {
    pub prefix: [u8; 16],
    pub mode: u32,
    pub other: u32,
    pub frozen: BTreeSet<Address>,
    pub tail: [u8; 0x158 - 0x30],
}

impl Spot {
    #[inline(always)]
    pub fn frozen(&self, user: &Address, index: usize) -> bool {
        let token = self.tokens.get(index).unwrap();
        token.mode == 1 && token.frozen.contains(user)
    }

    #[inline(never)]
    pub fn pair(&self, user: Address, index: usize) -> bool {
        let pair = self.pairs[index];
        self.frozen(&user, pair[0]) || self.frozen(&user, pair[1])
    }
}

#[cfg(pair_root)]
fn main() {
    std::hint::black_box(Spot::pair as *const ());
}

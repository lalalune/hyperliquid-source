#![allow(dead_code)]
mod allocator;
struct Certs([u64; 32]);
impl Drop for Certs {
    #[inline(always)]
    fn drop(&mut self) {
        release(self)
    }
}
#[inline(never)]
fn release(c: &mut Certs) {
    if std::hint::black_box(c).0[0] == 0 {
        panic!()
    }
}
#[repr(C)]
pub struct Block {
    hashes: Vec<[u8; 32]>,
    certs: Certs,
    extra: [u8; 4],
    proposer: [u8; 20],
    sig: [u8; 65],
}
// Layout probe only. The endpoints constrain the success niche to 46.
// No helper is called with an actual error payload.
#[repr(u8)]
pub enum Failure {
    Other([u8; 7], u64, [u64; 7]) = 0,
    InvalidSigner = 1,
    Last = 45,
}
unsafe extern "Rust" {
    fn lookup(state: &u8, round: u64) -> Result<&u8, Failure>;
    fn check(msg: &(u64, &Block), proposer: &[u8; 20], sig: &[u8; 65], set: &u8) -> bool;
    fn rules(b: &Block, state: &u8) -> Result<(), Failure>;
}
include!("constants.rs");
mod owned;
impl owned::SignedBlock for Block {
    fn certificate_words(&self) -> &[u64; 27] {
        self.certs.0.first_chunk().unwrap()
    }
    fn proposer(&self) -> &[u8; 20] {
        &self.proposer
    }
    fn signature(&self) -> &[u8; 65] {
        &self.sig
    }
}
impl owned::Backend<Block> for u8 {
    type Stakes = u8;
    type Error = Failure;
    fn lookup(&self, round: u64) -> Result<&u8, Failure> {
        unsafe { lookup(self, round) }
    }
    fn check(msg: &(u64, &Block), proposer: &[u8; 20], sig: &[u8; 65], set: &u8) -> bool {
        unsafe { check(msg, proposer, sig, set) }
    }
    fn invalid_signer() -> Failure {
        Failure::InvalidSigner
    }
    fn rules(&self, b: &Block) -> Result<(), Failure> {
        unsafe { rules(b, self) }
    }
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn admit(block: Block, state: &u8) -> Result<Block, Failure> {
    owned::admit(block, state)
}

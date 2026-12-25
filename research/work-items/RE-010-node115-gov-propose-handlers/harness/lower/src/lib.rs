//! Callees of other crates: stand-ins with the observed arguments and results.
mod err;
pub use err::L1Error;
pub type User = [u8; 20];
pub type Hash = [u8; 32];
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode { A, B, C, D }
#[derive(Clone, Copy)]
pub struct Time { pub date: u32, pub secs: u32, pub frac: u32 }
pub struct SpotMeta { pub pairs: Vec<[u64; 4]>, pub tokens: Vec<[u64; 43]> }
#[repr(C)]
pub struct SpotLedger { pub has_native: bool, pub native: usize }
pub struct Staking { pub proposals: Vec<Proposal>, pub total: u64 }
#[repr(C)]
pub struct Supply { pub rows: Vec<[u64; 4]>, pub first: u64, pub second: u64, pub total: u64, pub count: u64 }

pub struct Proposal { pub time: Time, pub mode: Mode, pub user: User, pub id: Hash, pub title: String, pub description: String, pub kind: u8, pub supply: u64 }
const _: [(); 0x50] = [(); std::mem::offset_of!(Proposal, supply)];
const _: [(); 0x58] = [(); std::mem::offset_of!(Proposal, time)];
const _: [(); 0x64] = [(); std::mem::offset_of!(Proposal, user)];
const _: [(); 0x78] = [(); std::mem::offset_of!(Proposal, mode)];
const _: [(); 0x80] = [(); std::mem::size_of::<Proposal>()];
#[inline(never)]
pub fn supply(meta: &SpotMeta, token: usize, ledger: &SpotLedger, staking: &Staking) -> Result<Supply, L1Error> {
    if token >= meta.tokens.len() { return Err(L1Error::Text(format!("{token}"))); }
    Ok(Supply { rows: vec![[ledger.native as u64; 4]], first: 1, second: 2, total: staking.total, count: 4 })
}
#[inline(never)]
pub fn propose(staking: &mut Staking, proposal: Proposal) -> Result<(), L1Error> {
    if staking.proposals.len() > 100 { return Err(L1Error::Text(proposal.title)); }
    staking.proposals.push(proposal); Ok(())
}

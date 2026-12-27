//! Debug output of a pair of a transaction hash and a transaction that prints its own hash. Layouts follow the operands of node #115 0x4d99670.
use std::fmt;
use std::sync::Arc;
use tiny_keccak::{Hasher, Keccak};
#[derive(Clone, Copy, PartialEq, Eq)] pub struct H256(pub [u8; 32]);
unsafe extern "Rust" { fn hex_text(h: &H256, f: &mut fmt::Formatter<'_>) -> fmt::Result; }
impl fmt::Debug for H256 { #[inline(never)] fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { unsafe { hex_text(self, f) } } }
#[derive(Clone, Copy, PartialEq, Eq, Debug)] pub struct ConsensusTxHash(pub H256);
pub fn keccak(bytes: &[u8]) -> H256 { let mut out = [0u8; 32]; let mut k = Keccak::v256(); k.update(bytes); k.finalize(&mut out); H256(out) }
pub struct Tx(pub Arc<Vec<u8>>);
impl Tx { pub fn hash(&self) -> ConsensusTxHash { ConsensusTxHash(keccak(&self.0)) } }
impl fmt::Debug for Tx { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{:?}", self.hash()) } }
#[unsafe(no_mangle)] pub static ROWS: fn(&Vec<(ConsensusTxHash, Tx)>, &mut fmt::Formatter<'_>) -> fmt::Result = |v, f| f.debug_list().entries(v).finish();
#[unsafe(no_mangle)] pub static HASHES: fn(&Vec<ConsensusTxHash>, &mut fmt::Formatter<'_>) -> fmt::Result = |v, f| f.debug_list().entries(v).finish();
#[unsafe(no_mangle)] pub static TX: fn(&Tx, &mut fmt::Formatter<'_>) -> fmt::Result = |v, f| f.debug_tuple("Tx").field(v).finish();

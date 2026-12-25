//! Callees and types of other crates: stand-ins with the observed arguments and results.
mod err;
pub use err::L1Error;
use std::sync::LazyLock;
pub type User = [u8; 20];
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode { A, B, C, D }
#[repr(C)]
pub struct SpotLedger { pub has_native: bool, pub native: usize }
/// Kind of an account, at least five values.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind { K0, K1, K2, K3, K4 }
#[repr(C)]
pub struct UserRow { _p: [u32; 15], pub kind: Kind, _q: [u8; 3] }
pub static EMPTY: LazyLock<UserRow> = LazyLock::new(|| UserRow { _p: [0; 15], kind: Kind::K0, _q: [0; 3] });
pub enum LabelError { Length, Canonical, Case }
#[inline(never)]
pub fn label_rule(label: &str) -> Result<(), LabelError> { match label.len() { 0 | 1 => Err(LabelError::Length), 2 => Ok(()), 3 => Err(LabelError::Case), _ => Err(LabelError::Canonical) } }
#[inline(never)]
pub fn parse_share(text: &str) -> Result<u64, L1Error> { text.parse().map_err(|_| L1Error::Text(String::from(text))) }
#[inline(never)]
pub fn validate_genesis(ledger: &SpotLedger, token: usize) -> Result<u64, L1Error> { if token == ledger.native { return Err(L1Error::Text(format!("{token}"))); } Ok(token as u64) }

use crate::assoc::Assoc;
use serde::Serialize;
#[cfg(not(ss_simple))]
#[derive(Serialize, PartialEq, Default)]
pub enum SettleState { #[default] None, Some(Assoc<u64, String>, Assoc<u64, Vec<String>>) }
#[cfg(ss_simple)]
#[derive(Serialize, PartialEq, Default)]
pub enum SettleState { #[default] None, Some(Assoc<u64, u64>, [u64; 4]) }
#[cfg(ss_mid)]
pub type _Unused = ();

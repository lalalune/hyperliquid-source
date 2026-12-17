//! Block context, agents and multi-signature users (component `l1_shared`).
use super::*;

#[derive(Ser, Clone, Copy, Default, PartialEq)] pub struct SystemNonce(pub u64);
#[derive(Ser, PartialEq)] pub struct Context { #[serde(rename = "hardfork_height")] hardfork_height: u64, #[serde(skip_serializing_if = "is_default")] hardfork: small::Hardfork, height: u64,  tx_index: Option<usize>, #[serde(rename = "round", skip_serializing_if = "is_default")] round: Round, time: Time, prev_time: Time, next_oid: u64, next_lid: u64, #[serde(skip_serializing_if = "is_default")] next_twap_id: u64, #[serde(skip_serializing_if = "is_default")] system_nonce: SystemNonce, #[serde(skip_serializing_if = "is_default")] use_system_nonce: bool, #[serde(skip_serializing_if = "is_default")] mac: u64 }
/// A state without a transaction index decodes as the first transaction.
fn first_tx() -> Option<usize> { Some(0) }
#[derive(Ser, PartialEq)] pub struct MainAgent { #[serde(rename = "v", skip_serializing_if = "is_default")] pub v: Option<Time>, #[serde(rename = "a")] pub a: Address }
#[derive(Ser, PartialEq)] pub struct ExtraAgent { #[serde(rename = "n", skip_serializing_if = "is_default")] pub n: String, #[serde(rename = "v", skip_serializing_if = "is_default")] pub v: Option<Time>, #[serde(rename = "a")] pub a: Address }
#[derive(Ser, PartialEq)] pub struct MultiSigSigners { #[serde(rename = "authorizedUsers")] pub authorized_users: std::collections::BTreeSet<User>, pub threshold: usize }
#[derive(Ser, PartialEq)] pub struct MultiSigTracker { pub user_to_multi_sig_signers: L1Map<User, MultiSigSigners> }
pub fn run() {
    all::<Context>();
    all::<MainAgent>();
    all::<ExtraAgent>();
    all::<MultiSigTracker>();
}

//! Block context, agents and multi-signature users (component `l1_shared`).
use super::*;

#[derive(De, Clone, Copy, Default)] pub struct SystemNonce(pub u64);
#[derive(De)] pub struct Context { #[serde(rename = "hardfork_height", alias = "initial_height")] hardfork_height: u64, #[serde(default)] hardfork: small::Hardfork, height: u64, #[serde(default = "first_tx")] tx_index: Option<usize>, #[serde(rename = "round", alias = "consensus_round", default)] round: Round, time: Time, prev_time: Time, next_oid: u64, next_lid: u64, #[serde(default)] next_twap_id: u64, #[serde(default)] system_nonce: SystemNonce, #[serde(default)] use_system_nonce: bool, #[serde(default)] mac: u64 }
/// A state without a transaction index decodes as the first transaction.
fn first_tx() -> Option<usize> { Some(0) }
#[derive(De)] pub struct MainAgent { #[serde(rename = "v", alias = "validUntil", default)] pub v: Option<Time>, #[serde(rename = "a", alias = "address")] pub a: Address }
#[derive(De)] pub struct ExtraAgent { #[serde(rename = "n", alias = "name", default)] pub n: String, #[serde(rename = "v", alias = "validUntil", default)] pub v: Option<Time>, #[serde(rename = "a", alias = "address")] pub a: Address }
#[derive(De)] pub struct MultiSigSigners { #[serde(rename = "authorizedUsers", alias = "au", alias = "authorized_users")] pub authorized_users: std::collections::BTreeSet<User>, pub threshold: usize }
#[derive(De)] pub struct MultiSigTracker { pub user_to_multi_sig_signers: L1Map<User, MultiSigSigners> }
pub fn run(b: &[u8]) {
    use_it::<Context>(b);
    use_it::<Option<Context>>(b);
    use_it::<MainAgent>(b);
    use_it::<Option<MainAgent>>(b);
    use_it::<ExtraAgent>(b);
    use_it::<Option<ExtraAgent>>(b);
    use_it::<MultiSigTracker>(b);
    use_it::<Option<MultiSigTracker>>(b);
}

#[inline(never)]
#[cfg(any(feature = "walk", not(feature = "plain")))]
pub fn walks() {
    super::WalkIt::go(std::hint::black_box(<std::collections::BTreeSet<User>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<User, MultiSigSigners>>::default()));
}

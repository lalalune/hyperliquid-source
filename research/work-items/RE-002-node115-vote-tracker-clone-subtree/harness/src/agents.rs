//! Block context, agents and multi-signature users (component `l1_shared`).
use super::*;

#[derive(Clone, Copy)] pub struct SystemNonce(pub u64);
#[derive(Clone)] pub struct Context { hardfork_height: u64, hardfork: small::Hardfork, height: u64, tx_index: Option<usize>, round: Round, time: Time, prev_time: Time, next_oid: u64, next_lid: u64, next_twap_id: u64, system_nonce: SystemNonce, use_system_nonce: bool, mac: u64 }
#[derive(Clone)] pub struct MainAgent { pub v: Option<Time>, pub a: Address }
#[derive(Clone)] pub struct ExtraAgent { pub n: String, pub v: Option<Time>, pub a: Address }
#[derive(Clone)] pub struct MultiSigSigners { pub authorized_users: std::collections::BTreeSet<User>, pub threshold: usize }
#[derive(Clone)] pub struct MultiSigTracker { pub user_to_multi_sig_signers: L1Map<User, MultiSigSigners> }

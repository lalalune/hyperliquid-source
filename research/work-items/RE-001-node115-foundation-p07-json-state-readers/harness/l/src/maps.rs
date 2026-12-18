//! Insertion-ordered maps of the exchange state that the records above do not contain.
use super::*;
use exch::{AbstractionCounters, Perp, SeqMap};

/// Nonces of one account, oldest first.
#[derive(De)]
pub struct NonceSetDe(VecDeque<u64>);
#[derive(De)]
#[serde(from = "NonceSetDe")]
pub struct NonceSet(VecDeque<u64>);
impl From<NonceSetDe> for NonceSet {
    fn from(NonceSetDe(nonces): NonceSetDe) -> Self {
        assert!(nonces.iter().is_sorted_by(|a, b| a < b), "nonce invariant");
        Self(nonces)
    }
}
#[derive(De, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum GrowthMode { Enabled, Disabled, Blocked }
#[derive(De)]
pub struct Hip3DeployerFee { pub fs: f64, pub gm: GrowthMode }
#[derive(De)]
pub struct Hip3DeployerFeeState { pub df: Hip3DeployerFee, pub lct: Option<Time> }
#[derive(De)]
pub struct Maps {
    pub nonces: SeqMap<Address, NonceSet>,
    pub fees: SeqMap<Perp, Hip3DeployerFeeState>,
    pub counters: SeqMap<User, AbstractionCounters>,
}
fn both<T: de::DeserializeOwned>(b: &[u8]) { use_it::<T>(b); use_it::<Option<T>>(b); }
pub fn run(b: &[u8]) { both::<NonceSet>(b); both::<Hip3DeployerFeeState>(b); both::<Maps>(b); }

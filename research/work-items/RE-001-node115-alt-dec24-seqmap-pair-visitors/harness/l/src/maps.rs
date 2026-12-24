//! The maps to read. Every build picks some of them, which also moves the codegen unit boundaries.
use super::*;
use exch::*;
#[derive(De)] pub struct Maps {
    #[cfg(feature = "extra")] pub extra: SeqMap<User, Vec<agents::ExtraAgent>>,
    #[cfg(feature = "sub")] pub sub: SeqMap<User, Vec<records::SubAccount>>,
    #[cfg(feature = "sots")] pub sots: SeqMap<SettledOutcome, SettledOutcomeSpec>,
    #[cfg(feature = "nonces")] pub nonces: SeqMap<Address, trackers::NonceSetV>,
    #[cfg(feature = "fees")] pub fees: SeqMap<User, book::FeeUserState>,
}
#[cfg(feature = "json")] #[derive(De)] pub struct JsonMaps { pub sots: SeqMap<SettledOutcome, SettledOutcomeSpec> }
pub fn rmp(b: &[u8]) { use_it::<Maps>(b); }
#[inline(never)]
pub fn json(s: &str) { #[cfg(feature = "json")] { let _ = std::hint::black_box(serde_json::from_str::<JsonMaps>(s)); } }

//! Payloads read a second time from serde's buffered `Content`: an internally tagged action
//! keeps its fields before it knows the variant. Only compiled with the `content` feature.
use super::*;

/// Text taken from an action before its content is checked; several fields share one reader.
#[derive(De)] pub struct Text(pub UnvalidatedCollection<String>);
#[derive(De)] pub struct UnvalidatedCollection<T>(pub T);
#[derive(De)] pub struct Units(pub u64);
#[derive(De)] pub struct Nonce(pub u64);
#[derive(De)] pub struct DecimalString(pub String);
#[derive(De)] pub struct Str(pub DecimalString);
#[derive(De)] pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);
#[derive(De)] #[serde(bound(deserialize = "K: Deserialize<'de> + Ord, V: Deserialize<'de>"))]
pub struct UnvalidatedMap<K, V>(pub UnvalidatedCollection<L1Map<K, V>>);
impl PartialEq for Text { fn eq(&self, o: &Self) -> bool { self.0 .0 == o.0 .0 } }
impl Eq for Text {}
impl PartialOrd for Text { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for Text { fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.0 .0.cmp(&o.0 .0) } }

#[derive(De)] #[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateVaultAction { pub name: Text, pub description: Text, pub initial_usd: Units, pub nonce: Nonce, pub max_usdc_fee: Option<Units> }

#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct SetGlobalAction {
    pub pxs: UnvalidatedVec<L1Map<Text, Str>>, pub external_perp_pxs: UnvalidatedMap<Text, Str>,
    pub usdt_usdc_px: Option<Str>, pub native_px: Option<Str>,
}

/// The vote settings that carry the two parameter records.
#[derive(De)] pub enum GasAuctionChange { D(votes::GasAuctionChangeParams), E }
#[derive(De)] pub enum VoteGlobal { G(GasAuctionChange), QQ(votes::NewPriorityRateDelayParams) }

/// Stand-in for the internally tagged action enum: only the variants of this family.
#[derive(De)] #[serde(tag = "type", rename_all = "camelCase")]
pub enum ContentAction { CreateVault(CreateVaultAction), SetGlobal(SetGlobalAction), VoteGlobal { action: VoteGlobal } }

/// The same payloads read from borrowed contents, as an untagged enum reads them.
#[derive(De)] #[serde(untagged)]
pub enum Untagged { A(CreateVaultAction), B(SetGlobalAction), C(votes::GasAuctionChangeParams), D(votes::NewPriorityRateDelayParams) }

/// Other records with the same field types, so that the field readers have more than one caller,
/// as they have in the node.
#[cfg(feature = "json")]
mod twins {
    use super::*;
    use std::num::NonZeroU64;
    #[derive(De)] pub struct GasTwin { pub d: Option<Unvalidated<NonZeroU64>>, pub s: Option<Unvalidated<u64>>, pub m: Unvalidated<u64> }
    #[derive(De)] pub struct RateTwin {
        pub d: Option<Unvalidated<votes::DurationString>>, pub r: Option<Unvalidated<String>>, pub e: Option<bool>, pub m: Option<Unvalidated<u64>>,
    }
    #[derive(De)] pub struct VaultTwin { pub name: Text, pub initial_usd: Units, pub nonce: Nonce, pub fee: Option<Units> }
    #[derive(De)] pub struct GlobalTwin { pub pxs: UnvalidatedVec<L1Map<Text, Str>>, pub px: Option<Str> }
    #[derive(De)] #[serde(tag = "type")]
    pub enum Twins { G(GasTwin), R(RateTwin), V(VaultTwin), P(GlobalTwin) }
}

pub fn run(b: &[u8]) {
    use_it::<ContentAction>(b);
    #[cfg(feature = "json")]
    use_it::<Untagged>(b);
    #[cfg(feature = "json")]
    use_it::<twins::Twins>(b);
}

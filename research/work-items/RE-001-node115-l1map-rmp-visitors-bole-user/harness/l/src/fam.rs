//! Records of the consensus, transport, storage and lending state that had no matched decoder.
use super::*;
use exch::{BackstopLiquidator, BucketCounter, BucketLimits, FpDecimal, Reserves, ScaledVlm};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::num::NonZeroU64;

/// At most two sentry addresses.
#[derive(De, Default)] #[serde(try_from = "Vec<Ipv4Addr>")] pub struct SentryIps(pub Vec<Ipv4Addr>);
impl TryFrom<Vec<Ipv4Addr>> for SentryIps {
    type Error = &'static str;
    fn try_from(v: Vec<Ipv4Addr>) -> Result<Self, Self::Error> { if v.len() > 2 { return Err("SentryIps can only have at most 2 IPs"); } Ok(Self(v)) }
}
/// A validator's own configuration file.
#[derive(De)] pub struct ValidatorConfig { pub key: Hash32, #[serde(default)] pub sentry_ips: SentryIps }
/// A state hash with the signatures of both validator sets.
#[derive(De)] pub struct ColdQuorumL1Hash { pub l1_hash: L1Hash, pub a: Vec<Signature>, pub b: Vec<Signature> }
#[derive(De, Clone, Copy)] pub enum Chain { Local, Sandbox, Testnet, Mainnet }
#[derive(De)] pub struct GossipConfigInner {
    pub root_node_ips: Vec<NodeIp>, pub try_new_peers: bool, pub chain: Chain, #[serde(default)] pub reserved_peer_ips: BTreeSet<Ipv4Addr>,
    #[serde(default)] pub n_gossip_peers: Option<u64>, #[serde(default)] pub split_client_blocks: bool,
}
/// An action sent on behalf of a multi-signature user.
#[derive(De)] pub struct MultiSigVecData {
    pub signature_chain_id: U256, pub multi_sig_user: User, pub signatures: votes::UnvalidatedVec<Signature>, pub outer_signer: Address,
    #[serde(with = "serde_bytes")] pub inner_custom_vec: Vec<u8>,
}
/// Indexed artifact as it is uploaded: the payload and the signatures over it.
#[derive(De)] pub struct SignedIndexedUpload { pub hvs: serde_json::Value, pub a: Vec<Signature>, pub b: Vec<Signature> }

/// State of a lattice hash: 1,024 16-bit lanes.
#[derive(De)] pub struct RawHash(#[serde(with = "serde_bytes")] pub [u8; 2048]);
impl Default for RawHash { fn default() -> Self { RawHash([0; 2048]) } }
#[derive(De, Default)] pub struct LtHash { pub n_elements: u64, pub n_bytes: u64, pub hash: RawHash }
#[derive(De)] pub struct LtHashes { pub accounts_hash: LtHash, pub contracts_hash: LtHash, pub storage_hash: LtHash }

/// The clock of the timing library the node links (`unix_millis`, milliseconds since the given instant).
static EPOCH: u64 = 0;
extern "Rust" { fn unix_millis(since: &u64) -> u64; }
impl BucketGuard {
    /// Guard whose last bucket is the current one.
    pub fn now(millis: u64) -> Self { let n = NonZeroU64::new(millis).unwrap(); BucketGuard(BucketGuardInner { last_bucket: unsafe { unix_millis(&EPOCH) } / n, bucket_millis: n }) }
}
fn limits(n: usize, m: u64) -> BucketLimits { BucketLimits { n, m: NonZeroU64::new(m).unwrap() } }
fn pmmt() -> u64 { 10 }
fn pmmu() -> u64 { 100_000 }
fn bog() -> BucketGuard { BucketGuard::now(3_000) }
fn pmdl() -> BucketLimits { limits(50_000, 86_400_000) }
fn pml() -> BucketLimits { limits(10, 60_000) }
fn ubgl() -> BucketLimits { limits(100, 60_000) }
fn ubul() -> BucketLimits { limits(10, 60_000) }
signed_qty!(UsdcNtliPriv, UsdcNtli);
/// Borrow and lend pool.
#[derive(De)] pub struct BolePool {
    #[serde(default)] pub dp: bool, #[serde(default)] pub du: bool, #[serde(default)] pub o: bool, #[serde(default)] pub os: bool,
    #[serde(default = "pmmt")] pub pmmt: u64, #[serde(default = "pmmu")] pub pmmu: u64, #[serde(default)] pub e: bool,
    #[serde(default)] pub pmv: ScaledVlm, #[serde(default)] pub pma: UsdcNtli, pub r: Reserves, pub p: f64, pub n: f64, pub b: BackstopLiquidator,
    #[serde(default = "bog")] pub bog: BucketGuard, #[serde(default = "pmdl")] pub pmdl: BucketLimits, #[serde(default = "pml")] pub pml: BucketLimits,
    #[serde(default)] pub uobc: BucketCounter, #[serde(default = "ubgl")] pub ubgl: BucketLimits, #[serde(default = "ubul")] pub ubul: BucketLimits,
    #[serde(default)] pub bwo: bool, pub mbs: UsdcNtl, pub u: L1Map<User, book::BoleUserState>,
}

pub fn run(b: &[u8]) {
    use_it::<ValidatorConfig>(b); use_it::<ColdQuorumL1Hash>(b); use_it::<GossipConfigInner>(b); use_it::<MultiSigVecData>(b);
    use_it::<SignedIndexedUpload>(b); use_it::<LtHash>(b); use_it::<LtHashes>(b); use_it::<BolePool>(b);
    // By-value walks of the two maps BolePool drops: they keep IntoIter::dying_next out of line, so the
    // BTreeMap drops inline into drop_in_place::<BolePool> and the element slice drop the way node #115 has them.
    crate::walk::<exch::BoleToken, exch::Reserve>(std::hint::black_box(Default::default()));
    crate::walk::<exch::BoleToken, exch::LegMap<exch::UserTokenLegState>>(std::hint::black_box(Default::default()));
    use_it::<votes::UnvalidatedString>(b); use_it::<Option<votes::UnvalidatedString>>(b);
}

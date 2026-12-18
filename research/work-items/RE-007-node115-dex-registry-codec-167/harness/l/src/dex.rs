//! HIP-3 records of the dex registry.
use super::*;
use indexmap::IndexMap;
use std::collections::BTreeSet;

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum DisabledState { #[default] Na, UserDisabled, ValidatorDisabled, #[serde(rename = "m")] M }
#[derive(De)]
pub struct Hip3State { pub last_settlement_time: Time, #[serde(default)] pub deploy_time: Time, #[serde(default)] pub n_reserve_deployments_used: usize, #[serde(default)] pub disabled_state: DisabledState, #[serde(default)] pub m: bool }
#[derive(De)]
pub struct Hip3Limits {
    pub total_oi_cap2: u64, pub oi_sz_cap_per_perp: u64, pub max_transfer_ntl2: u64, pub max_under_initial_margin_transfer_ntl2: u64,
    pub daily_px_range: std::num::NonZeroU64, pub max_n_users_with_positions: usize,
}
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum StarAction { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Hip3DeployAction {
    RegisterAsset, SetOracle, InsertMarginTable, SetFeeRecipient, HaltTrading, SetMarginTableIds, SetOpenInterestCaps,
    SetFundingMultipliers, SetMarginModes, SetDeployerFees, SetFundingInterestRates, DisableDex, SetPerpAnnotation,
    MigrateDexQuoteToken, SetFundingClamps, Hip3Star(StarAction),
}
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hip3Deployer(pub Address);
#[derive(De)]
pub struct Hip3Schema {
    pub name: String, pub full_name: String, pub deployer: Hip3Deployer, pub oracle_updater: Option<User>, pub fee_recipient: Option<User>,
    #[serde(default)] pub asset_to_oi_cap: L1Map<usize, u64>, #[serde(default)] pub sub_deployers: L1Map<Hip3DeployAction, BTreeSet<User>>,
}
/// Insertion-ordered map stored as a list of pairs; a repeated key is an error.
pub struct PairMap<K, V>(pub IndexMap<K, V>);
impl<K, V> Default for PairMap<K, V> { fn default() -> Self { Self(IndexMap::default()) } }
struct Pairs<K, V>(PhantomData<(K, V)>);
impl<'de, K: Deserialize<'de> + std::hash::Hash + Eq, V: Deserialize<'de>> Visitor<'de> for Pairs<K, V> {
    type Value = PairMap<K, V>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a sequence") }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<PairMap<K, V>, A::Error> {
        let mut map: IndexMap<K, V> = IndexMap::with_capacity(cautious::<(K, V)>(a.size_hint()));
        while let Some((k, v)) = a.next_element()? {
            if map.insert(k, v).is_some() { return Err(de::Error::custom("duplicate key".to_string())); }
        }
        Ok(PairMap(map))
    }
}
impl<'de, K: Deserialize<'de> + std::hash::Hash + Eq, V: Deserialize<'de>> Deserialize<'de> for PairMap<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.deserialize_seq(Pairs(PhantomData)) }
}
#[derive(De, Default)]
pub struct Hip3BackstopLiquidatorState { pub user_to_deposit: PairMap<User, u64> }
#[derive(De, Clone, Copy, PartialEq)]
pub struct Hip3ApprovedUserState { #[serde(default)] pub r: bool, #[serde(default)] pub b: bool }
#[derive(De, Default)]
pub struct Hip3StarState { #[serde(rename = "as", default)] pub a: L1Map<User, Option<Hip3ApprovedUserState>>, #[serde(default)] pub mes: L1Map<u64, u64> }
#[derive(De, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum GrowthMode { Enabled, Disabled, Blocked }
#[derive(De)]
pub struct Hip3DeployerFee { pub fs: f64, pub gm: GrowthMode }
#[derive(De)]
pub struct Hip3DeployerFeeState { pub df: Hip3DeployerFee, pub lct: Option<Time> }
#[derive(De)]
pub enum MainOrHip3 {
    Main { asset_to_recent_oi: L1Map<usize, i64>, override_max_oi_per_second: L1Map<usize, u64>, reset_recent_oi_bucket_guard: BucketGuard, assets_at_open_interest_cap: BTreeSet<usize> },
    Hip3 {
        limits: Hip3Limits, schema: Box<Hip3Schema>, state: Hip3State, #[serde(default)] hip3_backstop_liquidator_state: Hip3BackstopLiquidatorState,
        #[serde(default)] ss: Option<Hip3StarState>, #[serde(default)] df: PairMap<usize, Hip3DeployerFeeState>,
    },
}
/// Second by-value consumer of the open-interest set.
#[inline(never)]
fn walk_set(m: BTreeSet<usize>) { for x in m { std::hint::black_box(x); } }
/// By-value consumer whose callback may unwind, which drops the rest of the iterator.
#[inline(never)]
fn each_row<K, V>(m: std::collections::BTreeMap<K, V>, f: fn(K, V)) { for (k, v) in m { f(k, v); } }
/// By-value consumer of a sub-deployer set.
#[inline(never)]
fn walk_users(m: BTreeSet<User>) { for x in m { std::hint::black_box(x); } }
pub fn run(b: &[u8]) {
    crate::encode::run();
    std::hint::black_box((second_rows::<usize, u64> as fn(_) -> _, second_rows::<usize, i64> as fn(_) -> _, second_rows::<Hip3DeployAction, BTreeSet<User>> as fn(_) -> _));
    run_json(b);
    use_it::<MainOrHip3>(b); use_it::<Option<MainOrHip3>>(b); use_it::<Vec<MainOrHip3>>(b);
    contexts::<Hip3Limits>(b); contexts::<Hip3State>(b); contexts::<Hip3Schema>(b); contexts::<Hip3StarState>(b); contexts::<Hip3BackstopLiquidatorState>(b);
    walk::<usize, i64>(std::hint::black_box(Default::default()));
    walk::<User, Option<Hip3ApprovedUserState>>(std::hint::black_box(Default::default()));
    walk::<u64, u64>(std::hint::black_box(Default::default()));
    walk_users(std::hint::black_box(Default::default()));
    each_row::<Hip3DeployAction, BTreeSet<User>>(std::hint::black_box(Default::default()), std::hint::black_box(|_, _| ()));
    walk_set(std::hint::black_box(Default::default()));
    other_tables(std::hint::black_box(Default::default()), std::hint::black_box(Default::default()));
    contexts::<Hip3DeployerFeeState>(b); contexts::<Hip3ApprovedUserState>(b); contexts::<Hip3DeployAction>(b); contexts::<DisabledState>(b);
}
/// Tables with other row sizes keep hashbrown's size-generic helpers shared, as in the node.
#[inline(never)]
fn other_tables(a: hashbrown::HashTable<[u64; 3]>, b: hashbrown::HashTable<[u64; 5]>) { std::hint::black_box((a.len(), b.len())); }

/// `serde_json::from_str`: the target's readers skip the UTF-8 checks of the byte reader.
fn json<'a, T: Deserialize<'a>>(b: &'a [u8]) {
    let _ = std::hint::black_box(serde_json::from_str::<T>(std::str::from_utf8(b).unwrap_or("")));
}
fn jsons<'a, T: Deserialize<'a>>(b: &'a [u8]) { json::<Option<T>>(b); json::<(T, T)>(b); json::<Vec<T>>(b); }
pub fn run_json(b: &[u8]) {
    json::<MainOrHip3>(b); json::<Option<MainOrHip3>>(b); json::<Vec<MainOrHip3>>(b);
    jsons::<Hip3Limits>(b); jsons::<Hip3State>(b); jsons::<Hip3Schema>(b); jsons::<Hip3StarState>(b); jsons::<Hip3BackstopLiquidatorState>(b);
    jsons::<Hip3DeployerFeeState>(b); jsons::<Hip3ApprovedUserState>(b); jsons::<Hip3DeployAction>(b); jsons::<DisabledState>(b);
}
impl Default for Time { fn default() -> Self { missing::EPOCH } }

//! Reply payloads: sizes, alignments and owned fields as observed; names are inferred.
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

macro_rules! opaque {
    ($([$($gen:tt)*] $ty:ty, $word:expr;)*) => { $(
        impl<$($gen)*> Serialize for $ty {
            #[inline(never)]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                black_box(self);
                if black_box(false) {
                    return Err(serde::ser::Error::custom($word));
                }
                s.serialize_u64($word)
            }
        }
    )* };
}
opaque! {
    [const N: usize] Plain<N>, N as u64;
    [const N: usize] Named<N>, 100 + N as u64;
    [const N: usize, const K: usize] Heavy<N, K>, (200 + N * 9 + K) as u64;
    [] WebData2, 301; [] WebData3, 302; [] PerpMeta, 303; [] SpotMeta, 304; [] Clearinghouse, 305;
    [] SpotClearinghouse, 306; [] ExchangeStatus, 307; [] AssetData, 308; [] VaultSummary, 309; [] Agent, 310;
    [] UserFees, 311; [] SpotDeploy, 312; [] Auction, 313; [] Stake, 314; [] Signers, 315; [] Role, 316;
    [] MarginTable, 317; [] DexLimits, 318; [] BoleUser, 319; [] Reserve, 320; [] Five, 321; [] Annotation, 322;
    [] SettledOutcome, 323; [] Question, 324; [] Address, 325; [] Stars, 326; [] OutcomeMeta, 327; [] PerpDexStatus, 328; [] OpenOrder, 329; [] SubAccount, 330;
    [] SubAccount2, 331; [] Delegation, 332; [] PerpDex, 333; [] ValidatorL1Vote, 334;
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Plain<const N: usize>(pub [u64; N]);
#[repr(C)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Named<const N: usize>(pub String, pub [u64; N]);
/// An element whose destructor stays a separate function.
pub struct Heavy<const N: usize, const K: usize>(
    pub BTreeMap<String, Vec<String>>,
    pub Vec<String>,
    pub String,
    pub [u64; N],
);

pub enum Entries<T> {
    Tree(BTreeSet<T>),
    Flat(VecDeque<T>),
}
/// A keyed map: a tree, or rows in a ring buffer.
pub enum Map<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
pub enum Either<L, R> {
    Left(L),
    Right(R),
}
impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Either::Left(l) => l.next(),
            Either::Right(r) => r.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Either::Left(l) => l.size_hint(),
            Either::Right(r) => r.size_hint(),
        }
    }
}
/// Pairs kept as a tree map, or as rows in a ring buffer.
pub enum Pairs<K, V> {
    Tree(BTreeMap<K, V>),
    Flat(VecDeque<(K, V)>),
}
impl<K: Serialize, V: Serialize> Serialize for Pairs<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(match self {
            Pairs::Tree(map) => Either::Left(map.iter()),
            Pairs::Flat(rows) => Either::Right(rows.iter().map(|(k, v)| (k, v))),
        })
    }
}
impl<T: Serialize> Serialize for Entries<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(match self {
            Entries::Tree(set) => Either::Left(set.iter()),
            Entries::Flat(rows) => Either::Right(rows.iter()),
        })
    }
}

pub struct WebData2 {
    pub clearinghouse_state: Clearinghouse,
    pub leading_vaults: Vec<Named<3>>,
    pub total_vault_equity: f64,
    pub open_orders: Vec<OpenOrder>,
    pub agent_address: Option<Address>,
    pub agent_valid_until: Option<u64>,
    pub cum_ledger: f64,
    pub meta: PerpMeta,
    pub asset_ctxs: Vec<Plain<15>>,
    pub server_time: u64,
    pub is_vault: bool,
    pub user: Address,
    pub twap_states: Map<u64, Twap>,
    pub spot_state: SpotClearinghouse,
    pub spot_asset_ctxs: Vec<SpotContext>,
    pub perps_at_open_interest_cap: BTreeSet<String>,
}
#[repr(C)]
pub struct Twap {
    pub head: [u64; 2],
    pub coin: String,
    pub rest: [u64; 10],
}
#[repr(C)]
pub struct SpotContext {
    pub head: [u64; 2],
    pub coin: String,
    pub rest: [u64; 6],
}
/// An open order; a trigger order holds its children.
pub struct OpenOrder {
    pub coin: String,
    pub trigger_condition: String,
    pub children: Vec<OpenOrder>,
    pub order_type: String,
    pub rest: [u64; 9],
}
pub struct WebData3 {
    pub user_state: UserState,
    pub perp_dex_states: Vec<DexState>,
}
pub struct UserState {
    pub value: Option<f64>,
    pub rest: [u64; 8],
}
pub struct DexState {
    pub total_vault_equity: f64,
    pub perps_at_open_interest_cap: BTreeSet<String>,
    pub leading_vaults: Vec<Named<3>>,
}
#[repr(C)]
pub struct Asset {
    pub head: [u64; 2],
    pub name: String,
    pub rest: [u64; 3],
}
pub struct PerpMeta {
    pub universe: Vec<Asset>,
    pub margin_tables: Map<u64, MarginTable>,
    pub collateral_token: u64,
}
#[repr(C)]
pub struct Token {
    pub name: String,
    pub contract: Option<String>,
    pub full_name: Option<String>,
    pub rest: [u64; 12],
}
#[repr(C)]
pub struct SpotMeta {
    pub universe: Vec<Named<4>>,
    pub tokens: Vec<Token>,
}
pub struct OutcomeMeta(pub Vec<String>, pub Vec<String>);
#[repr(C)]
pub struct Position {
    pub head: [u64; 4],
    pub coin: String,
    pub rest: [u64; 11],
}
pub struct Clearinghouse {
    pub positions: Vec<Position>,
    pub rest: [u64; 11],
}
#[repr(C)]
pub struct Balance {
    pub head: [u64; 10],
    pub coin: String,
    pub rest: [u64; 3],
}
pub struct SpotClearinghouse {
    pub balances: Vec<Balance>,
    pub escrows: Vec<Named<2>>,
    pub ratio: Option<f64>,
    pub first: Option<Map<u64, f64>>,
    pub second: Option<Map<u64, f64>>,
    pub third: Option<Map<u64, f64>>,
    pub enabled: bool,
}
pub struct SubAccount {
    pub name: String,
    pub user: Address,
    pub master: Address,
    pub clearinghouse_state: Clearinghouse,
    pub spot_state: SpotClearinghouse,
}
pub struct SubAccount2 {
    pub name: String,
    pub user: Address,
    pub master: Address,
    pub dex_to_clearinghouse_state: Map<String, Clearinghouse>,
    pub spot_state: SpotClearinghouse,
    pub abstraction: u8,
}
pub struct ExchangeStatus {
    pub special: Option<Vec<String>>,
    pub time: u64,
}
#[repr(C)]
pub struct AssetData {
    pub coin: String,
    pub rest: [u64; 10],
}
pub enum Relationship {
    Normal,
    Child,
    Parent(BTreeSet<Address>),
}
pub struct VaultSummary {
    pub name: String,
    pub address: Address,
    pub leader: Address,
    pub tvl: u64,
    pub closed: bool,
    pub relationship: Relationship,
    pub created: u64,
}
#[repr(C)]
pub struct Agent {
    pub head: [u64; 2],
    pub name: String,
    pub rest: [u64; 3],
}
#[repr(C)]
pub struct UserFees {
    pub trial: Option<u64>,
    pub head: [u64; 6],
    pub daily: Vec<Plain<4>>,
    pub tiers: Vec<Plain<5>>,
    pub maker: Vec<Plain<2>>,
    pub staking: Vec<Plain<2>>,
    pub rest: [u64; 16],
}
pub struct GasAuction(pub Option<u64>, pub [u64; 5]);
pub struct SpotDeploy {
    pub gas_auction: GasAuction,
    pub states: Vec<DeployState>,
}
pub struct TokenSpec {
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
}
pub struct DeployState {
    pub token: u64,
    pub spec: TokenSpec,
    pub full_name: Option<String>,
    pub spots: Vec<u64>,
    pub max_supply: Option<f64>,
    pub hyperliquidity: Vec<u8>,
    pub total_genesis: f64,
    pub user_genesis: Vec<Plain<4>>,
    pub token_genesis: Vec<Plain<2>>,
    pub blacklist: Vec<Address>,
    pub fee_share: f64,
}
pub struct Delegation(pub [u64; 5]);
pub struct Auction(pub Option<u64>, pub [u64; 5]);
#[repr(C)]
pub struct Stake(pub [u64; 4]);
pub struct PerpDexStatus(pub f64);
pub struct Fee(pub u64);
impl Serialize for Fee {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        number(s, self.0)
    }
}
#[inline(never)]
fn number<S: Serializer>(s: S, value: u64) -> Result<S::Ok, S::Error> {
    s.serialize_u64(value)
}
pub struct Signers(pub BTreeSet<Address>, pub u64);
pub enum Role {
    Missing,
    User,
    Vault,
    Agent(Address),
    SubAccount(Address),
}
#[repr(C)]
pub struct MarginTable {
    pub description: String,
    pub tiers: Vec<Plain<2>>,
}
pub struct DexLimits {
    pub caps: Map<String, f64>,
    pub rest: [f64; 3],
}
#[repr(C)]
pub struct BoleUser {
    pub head: [u64; 2],
    pub tokens: Map<u64, Plain<6>>,
    pub rest: u64,
}
pub struct Reserve(pub Option<u64>, pub [u64; 10]);
pub enum Five {
    A,
    B,
    C,
    D,
    E,
}
pub struct Annotation {
    pub category: String,
    pub description: String,
    pub display_name: Option<String>,
    pub keywords: Vec<String>,
}
pub struct Detail {
    pub key: Option<u64>,
    pub name: String,
    pub title: String,
}
pub struct SettledOutcome {
    pub profile: Profile,
    pub name: String,
    pub value: f64,
    pub detail: Option<Detail>,
}
pub struct Profile {
    pub a: String,
    pub b: String,
    pub c: String,
    pub d: String,
    pub e: String,
    pub note: Option<String>,
    pub words: [u64; 2],
}
pub struct Question {
    pub name: String,
    pub description: String,
    pub words: [u64; 2],
    pub outcomes: BTreeSet<u64>,
}
pub struct Stars(pub Map<String, u16>);
pub struct PerpDex {
    pub name: String,
    pub full_name: String,
    pub first: Map<String, f64>,
    pub second: Map<u64, BTreeSet<Address>>,
    pub third: Map<String, f64>,
    pub fourth: Map<String, f64>,
    pub fifth: Map<String, f64>,
    pub rest: [u64; 8],
}

/// One validatorL1Votes row (224 bytes): the voted action, the voters and two plain words.
pub struct ValidatorL1Vote {
    pub action: crate::action::ValidatorL1VoteAction,
    pub votes: Option<BTreeSet<Address>>,
    pub rest: [u64; 2],
}
const _: () = assert!(size_of::<ValidatorL1Vote>() == 224);
const _: () = assert!(std::mem::offset_of!(ValidatorL1Vote, votes) == 0 && std::mem::offset_of!(ValidatorL1Vote, action) == 0x20);

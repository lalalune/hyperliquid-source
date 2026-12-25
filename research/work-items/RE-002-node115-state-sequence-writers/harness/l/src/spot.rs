//! Spot side of the exchange and the exchange-wide records of the saved state.
use super::*;
use exch::{FeeRateMap, Spot, SeqMap, Date};
use std::collections::BTreeSet;
use std::num::NonZeroU64;

/// Fixed-size bytes as alloy writes them: text for readable formats, a byte string otherwise.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct FixedBytes<const N: usize>(pub [u8; N]);
impl<const N: usize> Serialize for FixedBytes<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { if s.is_human_readable() { let mut b = const_hex::Buffer::<N, true>::new(); s.serialize_str(b.format(&self.0)) } else { s.serialize_bytes(&self.0) } }
}
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct EvmAddress(pub FixedBytes<20>);

#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct TokenId(pub H128);
#[derive(Ser)] pub struct TokenInfos(pub Vec<trackers::TokenInfo>);
#[derive(Ser, Clone, Copy, PartialEq, Eq)] pub enum QuoteTokenStatus { Enabled, Disabled }
#[derive(Ser, PartialEq)] pub struct Aqav2DayHistory { pub s: Wei, pub r: f64, pub i: Wei, pub a: bool }
#[derive(Ser, PartialEq)] pub struct Aqav2TokenInfo {
    pub tes: User, pub trs: User, pub tea: EvmAddress, pub erc: EvmAddress, #[serde(skip_serializing_if = "is_default")] pub ie: bool, pub wo: L1Map<Date, Wei>,
    #[serde(skip_serializing_if = "is_default")] pub ts: Wei, #[serde(skip_serializing_if = "is_default")] pub h: L1Map<Date, Aqav2DayHistory>,
}
#[derive(Ser, Default, PartialEq)] pub struct EvmEscrowCounter { #[serde(skip_serializing_if = "is_default")] pub n: u64, #[serde(skip_serializing_if = "is_default")] pub t: Time }
#[derive(Ser)] pub struct SpotMeta {
    pub spot_infos: Vec<trackers::SpotInfo>, pub token_infos: TokenInfos, pub token_id_to_token: L1Map<TokenId, Token>, pub canonical_tokens2: Vec<Token>, pub allow_duplicate_token_names: bool,
    pub token_to_approx_usdc_pxs: L1Map<Token, UsdcPx>, pub liquid_base_tokens: BTreeSet<Token>, pub token_name_to_canonical_deployer: L1Map<String, User>,
    pub token_to_first_time_enabled_as_quote: L1Map<Token, Time>, pub liquid_quote_tokens: BTreeSet<Token>, pub quote_token_to_status: L1Map<Token, QuoteTokenStatus>, pub outr: oracle_hip3::OutcomeTracker,
    #[serde(skip_serializing_if = "is_default")] pub ta2: L1Map<Token, Aqav2TokenInfo>, #[serde(skip_serializing_if = "is_default")] pub dtl: SeqMap<User, String>,
}
#[derive(Ser)] pub struct SpotClearinghouse {
    pub meta: SpotMeta, pub user_states: SeqMap<User, book::SpotUserState>, #[serde(skip_serializing_if = "is_default")] pub daily_exchange_scaled_and_raw_vlms: book::DailyScaledVlms,
    pub token_to_genesis: L1Map<Token, exch::TokenGenesis>, pub token_to_max_supply: L1Map<Token, Wei>, pub token_fees_collected: L1Map<Token, Wei>, #[serde(skip_serializing_if = "is_default")] pub native_token: Option<Token>,
    pub spot_dusting_opted_out_users: BTreeSet<User>, pub evm_transfer_escrows: L1Map<User, L1Map<Token, Wei>>, #[serde(skip_serializing_if = "is_default")] pub eec: EvmEscrowCounter,
    #[serde(skip_serializing_if = "is_default")] pub eebl: Option<votes::EvmEscrowLimits>, pub token_to_pending_evm_contract: L1Map<Token, small::EvmContract>,
    #[serde(skip_serializing_if = "is_default")] pub pmr: L1Map<User, BTreeSet<Token>>, #[serde(skip_serializing_if = "is_default")] pub soh: oracle_hip3::SettledOutcomeHistory,
}

#[derive(Ser, Clone, Copy, PartialEq)] #[serde(rename_all = "lowercase")] pub enum UtaKind { Technical, Treasury }
#[derive(Ser, PartialEq)] pub struct VersionReport { pub version: Option<H160>, pub time: Time }
#[derive(Ser)] pub struct ExchangeMisc {
    pub uta: L1Map<User, (usize, UtaKind)>, pub mou: oracle_hip3::OracleUpdates, #[serde(skip_serializing_if = "is_default")] pub sgd: Option<f64>, pub sog: BucketGuard,
    #[serde(skip_serializing_if = "is_default")] pub tde: bool, pub tce: bool, #[serde(skip_serializing_if = "is_default")] pub i: Option<(u64, bool)>, pub mtpt: usize, #[serde(skip_serializing_if = "is_default")] pub pmc: Time,
    #[serde(skip_serializing_if = "is_default")] pub sre: BTreeSet<User>, #[serde(skip_serializing_if = "is_default")] pub vpv: L1Map<CValidator, VersionReport>, pub aci: NonZeroU64,
}
/// Resting order size and price range of one spot pair.
#[derive(Ser)] pub struct Point { pub o: Option<Oid>, #[serde(rename = "p")] pub px: spot_qty::Px }
#[derive(Ser)] pub struct Range { pub order_sz: spot_qty::Sz, pub points: Vec<Point> }
#[derive(Ser)] pub struct Hyperliquidity { pub spot_to_range: L1Map<Spot, Option<Range>>, pub ensure_order_bucket_guard: BucketGuard }

/// Stand-in for the action enum: 240 bytes with an out-of-line writer.
pub struct Action([u64; 30]);
impl Serialize for Action { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0[..].serialize(s) } }
#[derive(Ser)] pub enum DelayedActionBroadcaster { Evm(FixedBytes<32>), Broadcaster(User) }
#[derive(Ser)] pub struct DelayedAction { pub user: User, pub action: Action, pub id: small::DelayedActionId, pub is_frontend: bool, pub expires_after: Option<u64>, pub broadcaster: DelayedActionBroadcaster }
#[derive(Ser)] pub struct ActionDelayer {
    pub delayed_actions: L1Map<Time, Vec<DelayedAction>>, pub user_to_n_delayed_actions: L1Map<User, usize>, #[serde(skip_serializing_if = "is_default")] pub ldb: L1Map<User, Time>,
    pub n_total_delayed_actions: usize, pub max_n_delayed_actions: usize, pub delay_scale: f64,
}
/// Which balances a user keeps in one account.
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum AbstractionKind { Perp(exch::Perp), Spot(Spot), Token(Token), Pdi(trackers::Pdi), ActivateDexAbstraction, ActivateUnifiedAccount, AllBoleTokens }
#[derive(Ser)] pub struct UserAbstractions(pub L1Map<User, BTreeSet<AbstractionKind>>);
#[derive(Ser)] pub struct UserMarks(pub L1Map<User, BTreeSet<User>>);

#[derive(Ser)] pub struct ActionTracker { pub eti: Time, pub vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>, pub qre: bool, pub sta: Standing }
#[derive(Ser)] pub struct HardPolicy { pub q: f64, pub i: f64 }
#[derive(Ser)] pub struct ValidatorL1VoteTracker { pub prune_bucket_guard: BucketGuard, pub at2: L1Map<votes::ValidatorL1VoteAction, ActionTracker>, pub active: bool, pub hc: HardPolicy }
#[derive(Ser)] pub struct IpOverrides { pub enabled: bool, pub ip_to_override_index: L1Map<std::net::Ipv4Addr, usize> }

/// The exchange record: every part is one field of it.
#[derive(Ser)] pub struct Locus {
    pub scl: SpotClearinghouse, pub ust: trackers::UserStates, pub uaR: UserAbstractions, pub qus: BTreeSet<User>, pub uac: UserMarks, pub hcm: Time, pub msc: ExchangeMisc,
    pub spot_books: Vec<book::Books<book::SpotMarket>>, pub spot_twap: book::TwapTracker<book::SpotMarket>,
}
#[derive(Ser)] pub struct Exchange { pub locus: Locus, pub hyperliquidity: Hyperliquidity, pub action_delayer: ActionDelayer, pub votes: ValidatorL1VoteTracker }
pub fn run() { all::<Exchange>(); all::<IpOverrides>(); all::<Option<FeeRateMap>>(); }

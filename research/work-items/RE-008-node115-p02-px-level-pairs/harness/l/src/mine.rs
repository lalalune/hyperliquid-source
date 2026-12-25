//! Map readers over the record types of the other modules.
use super::*;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use votes::{KeywordHint, MarginTableId, OutcomeSubDeployerActionVariant, ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange, UnvalidatedString, ValidatorL1VoteAction, VoteGlobalAction};
use trackers::PerpCoin;

macro_rules! keys { ($($n:ident($t:ty);)*) => { $(#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct $n(pub $t);)* } }
keys! { BridgeValidator(Hash32); OutcomeDeployer(User); L1TxHash(Hash32); ColdHardVoter(User); UnvalidatedKeyword(UnvalidatedString); Decibps(u64); }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub enum Hip3SubDeployerActionVariant { A, B, C, D, E, F, G, H }
/// Keyword hint of an outcome template, read under the serde name `Hint`.
#[derive(De)] #[serde(rename_all = "camelCase")] pub enum Hint { DateTime, Date, String, ShortString, HlPerp, UInt, UDecimal }
/// Hyperliquidity price range of a spot market (field names as in RE-002-node115-serde-family-b).
#[derive(De)] pub struct Point { pub o: Option<Oid>, #[serde(rename = "p")] pub px: spot_qty::Px }
#[derive(De)] pub struct Range { pub order_sz: spot_qty::Sz, pub points: Vec<Point> }
#[derive(De)] pub struct FirewallEntry { pub name: String, pub allowed: bool }

#[derive(De)] #[serde(untagged)] pub enum Either<T> { A(T), B(u64) }
/// Stand-in value for maps keyed by the uninhabited NoVoter: the node never decodes the value,
/// so only its layout (12 bytes, align 4) shows in the compiled readers.
#[derive(De)] pub struct Unobserved12(pub [u32; 3]);
fn rmp<T: de::DeserializeOwned>(b: &[u8]) { use_it::<T>(b); }
fn json<T: de::DeserializeOwned>(b: &[u8]) {
    let s = std::str::from_utf8(b).unwrap();
    let _ = std::hint::black_box(serde_json::from_str::<T>(s));
}
fn pair<K: Ord + de::DeserializeOwned, V: de::DeserializeOwned>(b: &[u8]) { rmp::<L1Map<K, V>>(b); json::<L1Map<K, V>>(b); }
fn content<K: Ord + de::DeserializeOwned, V: de::DeserializeOwned>(b: &[u8]) { rmp::<Either<L1Map<K, V>>>(b); json::<Either<L1Map<K, V>>>(b); }
pub fn run(b: &[u8]) {
    json::<L1Map<NoVoter, Unobserved12>>(b);
    json::<L1Map<u64, UniqueKeyState<(), Validator, NoVoter, Signature>>>(b); rmp::<L1Map<u64, UniqueKeyState<(), Validator, NoVoter, Signature>>>(b);
    json::<L1Map<UserNonce, UniqueKeyState<UserUsd, Validator, CValidator, ()>>>(b); rmp::<L1Map<UserNonce, UniqueKeyState<UserUsd, Validator, CValidator, ()>>>(b);
    json::<L1Map<Round, UniqueKeyState<AbciDigest, CValidator, Validator, Signature>>>(b); rmp::<L1Map<Round, UniqueKeyState<AbciDigest, CValidator, Validator, Signature>>>(b);
    json::<L1Map<TwapId, book::WaitingTwap<book::PerpMarket>>>(b); rmp::<L1Map<TwapId, book::WaitingTwap<book::PerpMarket>>>(b);
    json::<L1Map<TwapId, book::TwapState<book::PerpMarket>>>(b); rmp::<L1Map<TwapId, book::TwapState<book::PerpMarket>>>(b);
    json::<L1Map<votes::TemplateId, oracle_hip3::Template>>(b); rmp::<L1Map<votes::TemplateId, oracle_hip3::Template>>(b);
    json::<L1Map<User, Wei>>(b); rmp::<L1Map<User, Wei>>(b);
    json::<L1Map<User, u64>>(b); rmp::<L1Map<User, u64>>(b);
    json::<L1Map<CValidator, ()>>(b); rmp::<L1Map<CValidator, ()>>(b);
    json::<L1Map<CValidator, Signature>>(b); rmp::<L1Map<CValidator, Signature>>(b);
    json::<L1Map<CValidator, Wei>>(b); rmp::<L1Map<CValidator, Wei>>(b);
    json::<L1Map<CValidator, Stake>>(b); rmp::<L1Map<CValidator, Stake>>(b);
    json::<L1Map<CValidator, CValidatorProfile>>(b); rmp::<L1Map<CValidator, CValidatorProfile>>(b);
    json::<L1Map<CValidator, CValidatorState>>(b); rmp::<L1Map<CValidator, CValidatorState>>(b);
    json::<L1Map<CValidator, bridge::DepositStats>>(b); rmp::<L1Map<CValidator, bridge::DepositStats>>(b);
    json::<L1Map<CValidator, small::LatestValue<f64>>>(b); rmp::<L1Map<CValidator, small::LatestValue<f64>>>(b);
    json::<L1Map<CValidator, small::LatestValue<Px>>>(b); rmp::<L1Map<CValidator, small::LatestValue<Px>>>(b);
    json::<L1Map<User, StakingUserState>>(b); rmp::<L1Map<User, StakingUserState>>(b);
    json::<L1Map<UserNonce, Time>>(b); rmp::<L1Map<UserNonce, Time>>(b);
    json::<L1Map<oracle_hip3::ReferenceOracleKey, trackers::ReferenceOracleConfigChange>>(b); rmp::<L1Map<oracle_hip3::ReferenceOracleKey, trackers::ReferenceOracleConfigChange>>(b);
    json::<L1Map<oracle_hip3::ReferenceOracleKey, small::ErrDurGuard>>(b); rmp::<L1Map<oracle_hip3::ReferenceOracleKey, small::ErrDurGuard>>(b);
    json::<L1Map<Round, HeightTime>>(b); rmp::<L1Map<Round, HeightTime>>(b);
    json::<L1Map<Token, Time>>(b); rmp::<L1Map<Token, Time>>(b);
    json::<L1Map<User, Time>>(b); rmp::<L1Map<User, Time>>(b);
    json::<L1Map<CSigner, Time>>(b); rmp::<L1Map<CSigner, Time>>(b);
    json::<L1Map<(), UniqueKeyState<(), CValidator, CValidator, ()>>>(b); rmp::<L1Map<(), UniqueKeyState<(), CValidator, CValidator, ()>>>(b);
    json::<L1Map<book::PriorityKey, book::BookOrderKey>>(b); rmp::<L1Map<book::PriorityKey, book::BookOrderKey>>(b);
    json::<L1Map<User, UserDelegation>>(b); rmp::<L1Map<User, UserDelegation>>(b);
    json::<L1Map<UserNonce, UniqueKeyState<Hash32, Validator, NoVoter, ()>>>(b); rmp::<L1Map<UserNonce, UniqueKeyState<Hash32, Validator, NoVoter, ()>>>(b);
    json::<L1Map<exch::Perp, exch::Position>>(b); rmp::<L1Map<exch::Perp, exch::Position>>(b);
    json::<L1Map<BridgeEpoch, staking::EpochState>>(b); rmp::<L1Map<BridgeEpoch, staking::EpochState>>(b);
    json::<L1Map<String, User>>(b); rmp::<L1Map<String, User>>(b);
    json::<L1Map<trackers::TokenName, User>>(b); rmp::<L1Map<trackers::TokenName, User>>(b);
    json::<L1Map<AbciDigest, ValueState<CValidator, Validator, Signature>>>(b); rmp::<L1Map<AbciDigest, ValueState<CValidator, Validator, Signature>>>(b);
    json::<L1Map<L1Hash, ValueState<CValidator, Validator, Signature>>>(b); rmp::<L1Map<L1Hash, ValueState<CValidator, Validator, Signature>>>(b);
    json::<L1Map<bridge::EthEventId, UniqueKeyState<UserUsd, Validator, CValidator, ()>>>(b); rmp::<L1Map<bridge::EthEventId, UniqueKeyState<UserUsd, Validator, CValidator, ()>>>(b);
    json::<L1Map<exch::BoleToken, exch::LegMap<exch::UserTokenLegState>>>(b); rmp::<L1Map<exch::BoleToken, exch::LegMap<exch::UserTokenLegState>>>(b);
    json::<L1Map<exch::BoleToken, exch::Reserve>>(b); rmp::<L1Map<exch::BoleToken, exch::Reserve>>(b);
    json::<L1Map<exch::Date, spot_evm::Aqav2DayHistory>>(b); rmp::<L1Map<exch::Date, spot_evm::Aqav2DayHistory>>(b);
    json::<L1Map<exch::Date, Wei>>(b); rmp::<L1Map<exch::Date, Wei>>(b);
    json::<L1Map<UserUsd, ValueState<Validator, CValidator, ()>>>(b); rmp::<L1Map<UserUsd, ValueState<Validator, CValidator, ()>>>(b);
    json::<L1Map<Token, exch::UserBalance>>(b); rmp::<L1Map<Token, exch::UserBalance>>(b);
    json::<L1Map<CSigner, RetiredSigner>>(b); rmp::<L1Map<CSigner, RetiredSigner>>(b);
    json::<L1Map<User, trackers::VaultUserState>>(b); rmp::<L1Map<User, trackers::VaultUserState>>(b);
    json::<L1Map<Hash32, Wei>>(b); rmp::<L1Map<Hash32, Wei>>(b);
    json::<L1Map<User, TotalWithdrawal>>(b); rmp::<L1Map<User, TotalWithdrawal>>(b);
    json::<L1Map<User, exch::ReferralState>>(b); rmp::<L1Map<User, exch::ReferralState>>(b);
    json::<L1Map<User, Vote>>(b); rmp::<L1Map<User, Vote>>(b);
    json::<L1Map<User, f64>>(b); rmp::<L1Map<User, f64>>(b);
    json::<L1Map<Token, small::EvmContract>>(b); rmp::<L1Map<Token, small::EvmContract>>(b);
    json::<L1Map<spot_evm::TokenId, Token>>(b); rmp::<L1Map<spot_evm::TokenId, Token>>(b);
    json::<L1Map<Time, Vec<Withdrawal>>>(b); rmp::<L1Map<Time, Vec<Withdrawal>>>(b);
    json::<L1Map<Token, spot_evm::QuoteTokenStatus>>(b); rmp::<L1Map<Token, spot_evm::QuoteTokenStatus>>(b);
    json::<L1Map<usize, i64>>(b); rmp::<L1Map<usize, i64>>(b);
    json::<L1Map<NodeIp, i64>>(b); rmp::<L1Map<NodeIp, i64>>(b);
    pair::<User, agents::MultiSigSigners>(b);
    pair::<User, exch::ReferrerState>(b);
    pair::<User, L1Map<User, UserDelegation>>(b);
    pair::<User, BTreeSet<Token>>(b);
    pair::<OutcomeSubDeployerActionVariant, BTreeSet<User>>(b);
    pair::<Hip3SubDeployerActionVariant, BTreeSet<User>>(b);
    pair::<Round, BTreeSet<User>>(b);
    pair::<Round, CValidatorStakes>(b);
    pair::<ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange>(b);
    content::<ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange>(b);
    pair::<Unvalidated<PerpCoin>, UnvalidatedReferenceOracleConfigChange>(b);
    content::<Unvalidated<PerpCoin>, UnvalidatedReferenceOracleConfigChange>(b);
    pair::<User, Signature>(b);
    pair::<BridgeValidator, Signature>(b);
    pair::<BridgeValidator, staking::ValidatorState>(b);
    pair::<BridgeValidator, bool>(b);
    pair::<BridgeValidator, ()>(b);
    pair::<ColdHardVoter, ()>(b);
    pair::<exch::Perp, exch::Annotation>(b);
    pair::<exch::Spot, Option<Range>>(b); content::<exch::Spot, Option<Range>>(b);
    pair::<exch::Spot, records::ReserveAccumulator>(b);
    pair::<OutcomeDeployer, exch::DeployerState>(b);
    pair::<L1TxHash, Proposal>(b);
    pair::<oracle_hip3::ReferenceOracleKey, oracle_hip3::MedianStreamTracker<Px>>(b);
    pair::<oracle_hip3::ReferenceOracleKey, oracle_hip3::MedianStreamTracker<f64>>(b);
    pair::<Address, trackers::Vault>(b);
    pair::<Token, exch::TokenGenesis>(b);
    pair::<Token, spot_evm::Aqav2TokenInfo>(b);
    pair::<Oid, book::UntriggeredOrder<book::PerpMarket>>(b);
    pair::<Oid, book::UntriggeredOrder<book::SpotMarket>>(b);
    pair::<Oid, book::TriggerOrder<book::PerpMarket>>(b);
    pair::<Oid, book::TriggerOrder<book::SpotMarket>>(b);
    pair::<User, book::PerpUserState>(b);
    pair::<MarginTableId, trackers::MarginTableSerde>(b);
    pair::<CValidator, bool>(b);
    pair::<User, String>(b);
    pair::<String, String>(b);
    pair::<Unvalidated<String>, Option<String>>(b);
    content::<Unvalidated<String>, Option<String>>(b);
    pair::<User, ValidatorState>(b);
    pair::<User, Decibps>(b);
    pair::<User, Unvalidated<u64>>(b);
    pair::<String, Hint>(b);
    content::<String, Hint>(b);
    pair::<UnvalidatedKeyword, UnvalidatedString>(b);
    content::<UnvalidatedKeyword, UnvalidatedString>(b);
    pair::<Unvalidated<PerpCoin>, bool>(b);
    content::<Unvalidated<PerpCoin>, bool>(b);
    pair::<Unvalidated<PerpCoin>, u64>(b);
    content::<Unvalidated<PerpCoin>, u64>(b);
    pair::<Unvalidated<u64>, bool>(b);
    content::<Unvalidated<u64>, bool>(b);
    pair::<NodeIp, f64>(b);
    pair::<Ipv4Addr, FirewallEntry>(b);
    pair::<CSigner, UniqueKeyState<(), CValidator, CValidator, ()>>(b);
    pair::<BridgeEpoch, UniqueKeyState<(), CValidator, CValidator, ()>>(b);
    //pair::<VoteGlobalAction, ValueState<CValidator, CValidator, ()>>(b);
    //pair::<ValidatorL1VoteAction, EpochVote>(b);
}

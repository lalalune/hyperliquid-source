//! Row types of the remaining ordered maps.
use super::*;
use exch::{Date, Perp, Spot};
use oracle_hip3::{MedianStreamTracker, PxEmaTracker, ReferenceOracleKey};
use small::{DeterministicEma, ErrDurGuard, EvmContract, LatestValue, StakingLink};
use spot_evm::{Aqav2DailyInterestRecord, Aqav2TokenInfo, QuoteTokenStatus, TokenId};
use std::collections::BTreeSet;
use votes::{ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange, UnvalidatedString};

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct BridgeValidator(pub Hash32);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct L1TxHash(pub Hash32);
#[derive(Clone, De, PartialEq, Eq, PartialOrd, Ord)] pub struct UnvalidatedKeyword(pub String);
#[derive(Clone, De)] pub struct FirewallEntry { pub name: String, pub allowed: bool }
#[derive(Clone, De)] pub struct Delegation { pub wei: Wei, pub locked_until: Time }

macro_rules! maps { ($b:ident: $($k:ty => $v:ty),* $(,)?) => { $( use_it::<L1Map<$k, $v>>($b); )* } }
pub fn run(b: &[u8]) {
    maps!(b: Perp => Ntl, Perp => Px, Date => Wei, Token => UsdcPx, Token => QuoteTokenStatus, Token => Time, TokenId => Token,
        Token => EvmContract, Token => exch::TokenGenesis, Token => Aqav2TokenInfo, User => StakingLink, User => exch::ReferrerState,
        User => String, User => LatestValue<Px>, User => records::Decibps, User => L1Map<Token, Wei>);
    maps!(b: CValidator => Delegation, CValidator => bool, CSigner => UniqueKeyState<Round, CSigner, NoVoter, Time>,
        BridgeValidator => (), BridgeValidator => bool, BridgeValidator => Signature, BridgeValidator => staking::ValidatorState,
        L1TxHash => Proposal, Round => CValidatorStakes);
    maps!(b: Perp => DeterministicEma, Perp => PxEmaTracker, Perp => exch::Annotation, Spot => misc::Range, Spot => Option<misc::Range>,
        Spot => records::ReserveAccumulator, Date => Aqav2DailyInterestRecord, ReferenceOracleKey => ErrDurGuard,
        ReferenceOracleKey => MedianStreamTracker<Px>, ReferenceOracleScalar => UnvalidatedReferenceOracleConfigChange,
        UnvalidatedKeyword => UnvalidatedString, trackers::TokenName => User, std::net::Ipv4Addr => FirewallEntry,
        votes::OutcomeSubDeployerActionVariant => BTreeSet<User>, Time => Vec<User>);
}

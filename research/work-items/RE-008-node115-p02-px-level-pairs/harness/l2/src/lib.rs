#![allow(unused_imports)]
//! Second crate copy of the state decoders: the same records read through state_map_b.
use alt_state_decode::*;
use serde::Deserialize;
use state_map_b::L1Map;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// Decimal text of an oracle or mark price, read through `Unvalidated` (as in RE-001-foundation-coin-decimal-3726020).
#[derive(Deserialize)] pub struct DecimalString(pub String);

fn use_it<'a, T: Deserialize<'a>>(b: &'a [u8]) { let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b)); }

#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    use_it::<L1Map<(), ValueState<CValidator, CValidator, ()>>>(b);
    use_it::<L1Map<String, mine::Hint>>(b);
    use_it::<L1Map<BridgeEpoch, UniqueKeyState<(), CValidator, CValidator, ()>>>(b);
    use_it::<L1Map<CValidator, small::LatestValue<Px>>>(b);
    use_it::<L1Map<NodeIp, i64>>(b);
    use_it::<L1Map<Oid, book::TriggerOrder<book::PerpMarket>>>(b);
    use_it::<L1Map<Oid, book::UntriggeredOrder<book::PerpMarket>>>(b);
    use_it::<L1Map<Px, book::Level<book::PerpMarket>>>(b);
    use_it::<L1Map<Round, BTreeSet<H160>>>(b);
    use_it::<L1Map<Round, UniqueKeyState<AbciDigest, CValidator, Validator, Signature>>>(b);
    use_it::<L1Map<Token, Wei>>(b);
    use_it::<L1Map<Token, exch::TokenGenesis>>(b);
    use_it::<L1Map<Token, Aqav2TokenInfo>>(b);
    use_it::<L1Map<Unvalidated<String>, Option<String>>>(b);
    use_it::<L1Map<Unvalidated<trackers::PerpCoin>, votes::UnvalidatedReferenceOracleConfigChange>>(b);
    use_it::<L1Map<Unvalidated<trackers::PerpCoin>, bool>>(b);
    use_it::<L1Map<Unvalidated<u64>, bool>>(b);
    use_it::<L1Map<User, BTreeSet<Token>>>(b);
    use_it::<L1Map<User, UserDelegation>>(b);
    use_it::<L1Map<User, agents::MultiSigSigners>>(b);
    use_it::<L1Map<User, L1Map<User, UserDelegation>>>(b);
    use_it::<L1Map<UserNonce, UniqueKeyState<UserUsd, Validator, CValidator, ()>>>(b);
    use_it::<L1Map<UserUsd, ValueState<Validator, CValidator, ()>>>(b);
    use_it::<L1Map<bridge::EthEventId, bridge::FinishedDeposit>>(b);
    use_it::<L1Map<exch::BoleToken, exch::LegMap<exch::UserTokenLegState>>>(b);
    use_it::<L1Map<exch::Spot, records::ReserveAccumulator>>(b);
    use_it::<L1Map<exch::Spot, Option<mine::Range>>>(b);
    use_it::<L1Map<mine::Hip3SubDeployerActionVariant, BTreeSet<User>>>(b);
    use_it::<L1Map<mine::L1TxHash, Proposal>>(b);
    use_it::<L1Map<mine::UnvalidatedKeyword, votes::UnvalidatedString>>(b);
    use_it::<L1Map<votes::ReferenceOracleScalar, votes::UnvalidatedReferenceOracleConfigChange>>(b);
    use_it::<L1Map<Ipv4Addr, mine::FirewallEntry>>(b);
    use_it::<L1Map<Unvalidated<trackers::PerpCoin>, Unvalidated<DecimalString>>>(b);
    use_it::<L1Map<mine::UnvalidatedKeyword, mine::Hint>>(b);
}

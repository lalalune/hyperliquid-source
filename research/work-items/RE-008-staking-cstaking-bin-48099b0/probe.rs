//! RE-008 #3928. Only the MessagePack bin path. Field names and the
//! stakes shape follow RE-008-alt-state-type-decoders (MIT).
#![allow(dead_code)]
use serde::Deserialize;

use std::fmt;
#[repr(transparent)]
#[derive(Debug)]
pub struct Error(rmp_serde::decode::Error);
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}
impl std::error::Error for Error {}
impl serde::de::Error for Error {
    #[inline(never)]
    fn invalid_length(n: usize, expected: &dyn serde::de::Expected) -> Self {
        Self(serde::de::Error::invalid_length(n, expected))
    }
    #[inline(never)]
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(serde::de::Error::custom(msg))
    }
}

#[derive(Deserialize)]
struct EpochTracker {
    epoch_values: EpochValues,
    current: CValidatorStakes,
    period: std::num::NonZeroU64,
    n_keep: u64,
    current_round: u64,
}
#[derive(Deserialize)]
pub struct CStaking {
    stakes: EpochTracker,
    allowed_validators: std::collections::BTreeSet<Key>,
    allow_all_validators: bool,
    // The remaining fields are unreachable on byte input and use layout stand-ins.
    broadcasters: u64,
    validator_to_profile: u64,
    delegations: u64,
    proposals: u64,
    stakes_decay_bucket_guard: u64,
    jailed_signers: u64,
    jvt: u64,
    jail_until: u64,
    signer_to_last_manual_unjail_time: u64,
    retired_signers: u64,
    native_token_reserve: u64,
    stage_reward_bucket_guard: u64,
    validator_to_staged_rewards: u64,
    distribute_reward_bucket_guard: u64,
    user_states: u64,
    pending_withdrawals: u64,
    self_delegation_requirement: u64,
    disabled_validators: u64,
    disabled_node_ips: u64,
    validator_to_state: u64,
    lsc: u64,
    gms: u64,
    vms: u64,
}
type Input<'a> =
    serde::de::value::SeqDeserializer<std::iter::Copied<std::slice::Iter<'a, u8>>, Error>;
#[inline(never)]
fn read_seq(s: Input<'_>) -> Result<CStaking, Error> {
    CStaking::deserialize(serde::de::value::SeqAccessDeserializer::new(s))
}
#[unsafe(no_mangle)]
pub fn parse(data: &[u8]) -> Result<CStaking, Error> {
    read_seq(Input::new(data.iter().copied()))
}

type Key = [u8; 20];
#[derive(Deserialize)]
struct EpochValues {
    initial_round: u64,
    round_to_val: Map<u64, CValidatorStakes>,
}
#[derive(Deserialize)]
struct CValidatorStakes {
    max_n_validators: Option<usize>,
    validator_to_stake: Map<Key, [u64; 2]>,
    hv: std::collections::BTreeSet<Key>,
}
#[derive(Deserialize)]
enum Map<K: Ord, V> {
    Small(std::collections::VecDeque<(K, V)>),
    Large(std::collections::BTreeMap<K, V>),
}

#[unsafe(no_mangle)]
pub fn wrong_length(count: usize, expected: &dyn serde::de::Expected) -> Error {
    serde::de::Error::invalid_length(count, expected)
}

#[unsafe(no_mangle)]
pub fn describe(msg: fmt::Arguments<'_>) -> Error {
    serde::de::Error::custom(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(data: &[u8], expected: &str) {
        let e = parse(data)
            .err()
            .expect("the first byte cannot be an EpochTracker");
        assert_eq!(e.to_string(), expected);
        let mut msg = vec![0xc4, data.len() as u8];
        msg.extend_from_slice(data);
        let actual = rmp_serde::from_slice::<CStaking>(&msg)
            .err()
            .expect("bin rejected");
        assert_eq!(actual.to_string(), expected);
    }
    #[test]
    fn empty_and_truncated() {
        check(
            &[],
            "invalid length 0, expected struct CStaking with 26 elements",
        );
        assert!(rmp_serde::from_slice::<CStaking>(&[0xc4, 1]).is_err());
    }
    #[test]
    fn first_byte_and_suffix() {
        for x in 0..=255 {
            let expected = format!("invalid type: integer `{x}`, expected struct EpochTracker");
            check(&[x], &expected);
            check(&[x, 0, 255], &expected);
        }
    }
}

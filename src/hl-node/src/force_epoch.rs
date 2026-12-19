//! `ForceIncreaseEpochAction` (action arm 9). `0x2c08dac` calls `0x2399040`,
//! which runs `0x36c93c0` (slot `0x64e50e8`) on the validator history at
//! Exchange `+0x3f08` with the mode byte Exchange `+0xb9a`. Only when that
//! succeeds does it ask the history for its newest epoch (`0x36c8780`, slot
//! `0x64e50f0`) and open the bridge signature round of that epoch
//! (`0x3688f90`, Exchange `+0xc90`), as a publishing begin block does. An open
//! round (`0x9e`) is dropped (`0x2c94f00`) and the action still succeeds.
//!
//! The signatures are of the cold addresses (snapshot value `+0x34`,
//! [`Profile::cold`]), and the weights are the summed delegations
//! ([`Profile::power`]): `0x36c7f70` gets its rows from `0x3bcb550`, which
//! calls the stake rows `0x3dd9480`, which call `0x4351de0`. The rules of
//! `0x36c93c0` are in `research/work-items/RE-010-node115-force-epoch`, the
//! rest in `RE-011-i3917-bridge-force-epoch`.

use action_dispatch::force_epoch::{Signatory, SignedKey, force_increase_epoch};
use action_dispatch::selection::DispatchError;
use action_wire::Address;
use action_wire::user::nested::NestedAction;
use bridge::Bridge2State;
use global_constants::ChainName;

use crate::l1_validators::{L1Validators, Profile, ValidatorStore, newest_epoch};

/// `0x36c9706`: an epoch at or above `0x0ccc_cccc_cccc_cccc`. #115 puts the
/// epoch next to the tag; a result here has the tag only.
const TAG_EPOCH_TOO_LARGE: u16 = 0x154;

impl Signatory for Profile {
    fn epoch_signer(&self) -> Address {
        self.cold
    }
    fn stake(&self) -> u64 {
        self.power()
    }
}

#[derive(Debug)]
pub(crate) struct Request {
    pub rows: Vec<SignedKey>,
    pub epoch: u64,
    pub nonce: u64,
}

impl Request {
    pub fn decode(action: &[u8]) -> Option<Self> {
        match NestedAction::decode(action)? {
            NestedAction::ForceIncreaseEpoch { validators_and_signatures, new_active_epoch, nonce } => Some(Self {
                rows: validators_and_signatures.into_iter().map(|row| (row.validator, row.signature.0)).collect(),
                epoch: new_active_epoch,
                nonce,
            }),
            _ => None,
        }
    }
}

/// `Ok(Err(tag))` is a refusal with a #115 tag. The mode byte is the chain,
/// as for the begin-block publication.
pub(crate) fn run(
    validators: &mut L1Validators,
    bridge: &mut Bridge2State,
    chain: ChainName,
    request: &Request,
) -> Result<Result<(), u16>, String> {
    let store = validators.store.as_mut().ok_or("forcing an epoch without a validator store")?;
    let count = request.rows.len() as u64;
    let handled = match force_increase_epoch(store, count, request.epoch, request.nonce, Some(&request.rows), chain as u8)
    {
        Ok(_) => Ok(()),
        Err(DispatchError::Rejected(tag)) => Err(tag),
        Err(DispatchError::Overflow(_)) => Err(TAG_EPOCH_TOO_LARGE),
        Err(error) => return Err(format!("{error:?}")),
    };
    Ok(conclude(handled, store, bridge))
}

/// `0x2399119..0x2399224`, after `0x36c93c0`: its error is the result
/// (`0xf`); otherwise the result is a success (`0xe`) whatever the round does.
fn conclude(handled: Result<(), u16>, store: &ValidatorStore, bridge: &mut Bridge2State) -> Result<(), u16> {
    handled?;
    if let Some(epoch) = newest_epoch(store) {
        let _ = bridge.open_signature_round(epoch);
    }
    Ok(())
}

/// `RE-011-i3917-bridge-force-epoch/oracle.tsv`: `0x2399040` interpreted
/// over handler results, newest epochs and round replies.
#[cfg(test)]
mod tests {
    use super::*;
    use ::bridge::SignatureRound;

    const ORACLE: &str = include_str!("../../../research/work-items/RE-011-i3917-bridge-force-epoch/oracle.tsv");

    fn tag(text: &str) -> u16 {
        u16::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
    }

    #[test]
    fn the_end_of_arm_9_replays_the_interpreted_0x2399040() {
        let mut rows = 0;
        for line in ORACLE.lines().skip(1) {
            let c: Vec<_> = line.split('\t').collect();
            let [case, _arm, _mode, handler, newest, reply, result, error, round, dropped, _trace] = c[..] else {
                panic!("bad row {line}");
            };
            let mut store = crate::l1_validators::L1Validators::sample().store.unwrap();
            let snapshot = store.history[&182].clone();
            let newest: Option<u64> = (newest != "none").then(|| newest.parse().unwrap());
            store.history = newest.map(|epoch| (epoch, snapshot)).into_iter().collect();
            let mut state = crate::withdrawal_votes::recovery_vectors::bridge(ChainName::Testnet);
            // A reply of `0x9e` is a round that is open already, with a signature.
            let signed = SignatureRound { decided: true, signatures: [([9; 32], [8; 65])].into() };
            if reply == "0x9e"
                && let Some(epoch) = newest
            {
                state.validator_set_signatures.insert(epoch, signed.clone());
            }
            let before = state.validator_set_signatures.clone();
            let handled = if handler == "ok" { Ok(()) } else { Err(tag(handler)) };
            let got = conclude(handled, &store, &mut state);
            let want = match (result, error) {
                ("0xe", "-") => Ok(()),
                ("0xf", error) => Err(tag(error)),
                _ => panic!("bad result in {case}"),
            };
            assert_eq!(got, want, "{case}");
            let rounds = &state.validator_set_signatures;
            match (round, dropped) {
                ("-", "-") => assert_eq!(*rounds, before, "{case}"),
                (epoch, "-") => {
                    let epoch: u64 = epoch.parse().unwrap();
                    assert_eq!(before.get(&epoch), None, "{case}");
                    assert_eq!(rounds.get(&epoch), Some(&SignatureRound::default()), "{case}");
                    assert_eq!(rounds.len(), before.len() + 1, "{case}");
                }
                (epoch, "0x9e") => {
                    assert_eq!(rounds.get(&epoch.parse().unwrap()), Some(&signed), "{case}");
                    assert_eq!(*rounds, before, "{case}");
                }
                _ => panic!("bad round in {case}"),
            }
            rows += 1;
        }
        assert_eq!(rows, 10);
    }
}

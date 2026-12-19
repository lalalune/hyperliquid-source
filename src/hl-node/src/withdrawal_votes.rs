//! What validators send about an open withdrawal: their signatures for the
//! bridge contract (`0x44d7210`), and the Ethereum transaction that finalized
//! it (`0x44d7b10`).
//!
//! The evidence is in
//! `research/work-items/RE-011-node115-bridge-withdrawal-votes`.

use std::sync::LazyLock;

use action_wire::replay::BlockClock;
use action_wire::rmp_signable::exchange_agent_digest;
use action_wire::user::nested::NestedAction;
use action_wire::user::{L1Action, NamedAction};
use action_wire::{Address, recover::recover_address};
use bridge::finalize_vote::FinalizationAction;
use bridge::{Bridge2State, BridgeAgentPayload, BridgeMachineError, BridgeTime, ValidatorSetSnapshot};
use node115_consensus::{RecoveryContext, verification_primitives};

use crate::l1_validators::L1Validators;

#[derive(Debug)]
pub(crate) enum Request {
    Sign { user: Address, destination: Address, usd: u64, nonce: u64, signature: [u8; 65] },
    Finalized(FinalizationAction),
}

impl Request {
    pub fn decode(action: &[u8]) -> Option<Self> {
        if let Some(NestedAction::ValidatorSignWithdrawal { user, destination, usd, nonce, signature }) =
            NestedAction::decode(action)
        {
            return Some(Self::Sign { user, destination, usd, nonce, signature: signature.0 });
        }
        match NamedAction::parse(action)?.l1_action()? {
            L1Action::VoteEthFinalizedWithdrawal { user, destination, nonce, usd, eth_tx_hash } => {
                Some(Self::Finalized(FinalizationAction { hash: eth_tx_hash, nonce, amount: usd, user, destination }))
            }
            _ => None,
        }
    }
}

pub(crate) fn recover(payload: &BridgeAgentPayload, signature: &[u8; 65]) -> Option<Address> {
    static CURVE: LazyLock<RecoveryContext> = LazyLock::new(|| verification_primitives().curve);
    let digest = exchange_agent_digest(payload.source, payload.connection_id, payload.arb_chain_id);
    recover_address(&*CURVE, signature, &digest).ok()
}

/// The error is a #115 tag. The success does not say whether the vote decided.
pub(crate) fn run(
    validators: &L1Validators,
    bridge: &mut Bridge2State,
    now: BlockClock,
    signer: Address,
    request: &Request,
) -> Result<(), u16> {
    // The epoch is read after the amount and the recovery, so a missing one
    // must not hide their tags. Without validators, nobody passes that point.
    let (set, not_validator) = match validators.electorate() {
        Ok(set) => (set, None),
        Err(tag) => (ValidatorSetSnapshot { epoch: 0, validators: Vec::new() }, Some(tag)),
    };
    let result = match request {
        &Request::Sign { user, destination, usd, nonce, signature } => {
            bridge.sign_withdrawal(signer, user, destination, usd, nonce, signature, &set, recover)
        }
        Request::Finalized(action) => {
            let time = BridgeTime::new(now.date, now.seconds, now.nanos);
            bridge.vote_withdrawal_finalized(signer, action, time, &set)
        }
    };
    result.map(drop).map_err(|error| match (error, not_validator) {
        (BridgeMachineError::UnknownValidator(_), Some(tag)) => tag,
        (error, _) => error.discriminant().expect("every refusal here has a tag"),
    })
}

#[cfg(test)]
pub(crate) mod recovery_vectors;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge_ledger::empty;
    use crate::l1_validators::{Profile, ValidatorStore};
    use global_constants::ChainName;
    use node115_staking::snapshot_publication::{Member, Moment, Snapshot};
    use std::num::NonZeroU64;

    const USER: Address = [0x42; 20];
    const TO: Address = [0x11; 20];
    const NOW: BlockClock = BlockClock { date: 10, seconds: 20, nanos: 30 };

    fn validators(signers: &[Address], selected_epoch: u64) -> L1Validators {
        let other = Profile { cold: [0xcc; 20], stakes: [([0xdd; 20], 100)].into() };
        let member = |(index, &signer)| ([index as u8 + 1; 32], Member { signer, other: other.clone() });
        let moment = Moment { packed_date: 0, seconds: 0, nanos: 0 };
        let members = signers.iter().enumerate().map(member).collect();
        let store = ValidatorStore {
            history: [(1, Snapshot { members, moment })].into(),
            active: Default::default(),
            moment,
            period: NonZeroU64::new(1).unwrap(),
            selected_epoch,
            next_epoch: 2,
        };
        L1Validators { store: Some(store), ..Default::default() }
    }

    fn sign(usd: u64, byte: u8) -> Request {
        let mut signature = [1; 65];
        signature[32..64].fill(byte);
        signature[64] = 27;
        Request::Sign { user: USER, destination: TO, usd, nonce: 7, signature }
    }

    /// No private key: fixed signatures recover to some addresses, and those
    /// are the validators. A signed action cannot show this, because its own
    /// signature would have to recover to the same address.
    #[test]
    fn signatures_for_the_contract_are_checked() {
        let mut bridge = empty(ChainName::Testnet);
        bridge.bal = 1_000;
        let payload = bridge.request_withdrawal(USER, TO, 900, 7).unwrap();
        let signer = |byte| {
            let Request::Sign { signature, .. } = sign(900, byte) else { unreachable!() };
            recover(&payload, &signature).unwrap()
        };
        let signers = [1, 2, 3].map(signer);
        let set = validators(&signers, 1);
        let mut send = |set: &L1Validators, by, request| run(set, &mut bridge, NOW, by, &request);
        assert_eq!(send(&set, signers[0], sign(0x0ccc_cccc_cccc_cccc, 1)), Err(0x154));
        assert_eq!(send(&set, signers[0], sign(900, 0)), Err(0x7e));
        assert_eq!(send(&set, signers[0], sign(900, 2)), Err(0x12e));
        assert_eq!(send(&set, signers[0], sign(901, 1)), Err(0x12e));
        // The tag for a missing epoch comes after those of the signature.
        let none = validators(&signers, 2);
        assert_eq!(send(&none, signers[0], sign(900, 2)), Err(0x12e));
        assert_eq!(send(&none, signers[0], sign(900, 1)), Err(0x9b));
        assert_eq!(send(&validators(&signers[1..], 1), signers[0], sign(900, 1)), Err(0x2b));
        for (index, byte) in [1, 2, 3].into_iter().enumerate() {
            assert_eq!(send(&set, signers[index], sign(900, byte)), Ok(()));
        }
        let (key, request) = bridge.pending_withdrawals.first_key_value().unwrap();
        assert!(request.signed);
        assert_eq!(bridge.withdrawal_signatures[key].len(), 3);
    }

    /// The signers that `RE-010-node115-withdrawal-signatures/vectors.py`
    /// derives with its own hash and curve code, for r = s = 1. Both are
    /// little-endian.
    #[test]
    fn signers_equal_the_independent_vectors() {
        let rows = include_str!(
            "../../../research/work-items/RE-010-node115-withdrawal-signatures/vectors.tsv"
        );
        let mut checked = 0;
        for row in rows.lines().skip(1) {
            let cells: Vec<_> = row.split('\t').collect();
            let chain = match cells[0] {
                "2" => ChainName::Testnet,
                "3" => ChainName::Mainnet,
                // No address of a contract is known for the others.
                _ => continue,
            };
            let mut bridge = empty(chain);
            bridge.bal = u64::MAX;
            let (user, to) = (std::array::from_fn(|i| i as u8), std::array::from_fn(|i| i as u8 + 20));
            let (usd, nonce) = (cells[1].parse().unwrap(), cells[2].parse().unwrap());
            let payload = bridge.request_withdrawal(user, to, usd, nonce).unwrap();
            for (v, signer) in [(27, cells[8]), (28, cells[9])] {
                let mut signature = [0; 65];
                (signature[0], signature[32], signature[64]) = (1, 1, v);
                let found = recover(&payload, &signature).map(|a| crate::engine::format_hex_20(&a));
                assert_eq!(found.as_deref(), Some(&*format!("0x{signer}")));
            }
            checked += 1;
        }
        assert_eq!(checked, 6);
    }

    #[test]
    fn a_finalized_withdrawal_needs_no_signatures() {
        let mut bridge = empty(ChainName::Testnet);
        bridge.bal = 1_000;
        bridge.request_withdrawal(USER, TO, 900, 7).unwrap();
        let by = [[1; 20], [2; 20], [3; 20]];
        let set = validators(&by, 1);
        let action = FinalizationAction { hash: [9; 32], nonce: 7, amount: 900, user: USER, destination: TO };
        let mut send = |set: &L1Validators, by, action| run(set, &mut bridge, NOW, by, &Request::Finalized(action));
        let large = FinalizationAction { amount: u64::MAX, ..action };
        assert_eq!(send(&validators(&by, 2), by[0], large), Err(0x154));
        assert_eq!(send(&validators(&by, 2), by[0], action), Err(0x9b));
        for signer in by {
            assert_eq!(send(&set, signer, action), Ok(()));
        }
        assert_eq!(send(&set, by[0], action), Err(0x94));
        assert!(bridge.pending_withdrawals.is_empty());
        let time = BridgeTime::new(10, 20, 30);
        assert_eq!(bridge.finished_withdrawal_to_time.values().collect::<Vec<_>>(), [&time]);
    }
}

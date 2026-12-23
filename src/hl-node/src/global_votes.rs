//! `VoteGlobalAction` (action arm 20) for its choice `G`: validators vote on the
//! last height of the chain. Every other choice still refuses the block.
//!
//! The voters are the signers of the selected epoch, and an address of the list
//! of the chain (`0x2bf00f0`). For `G` more than two thirds of the stake decide,
//! without an address of the list (`0x2bf03e3`). The vote that decides removes
//! every open proposal and stores the height (`0x28cf27a`, `0x2bee670`), also if
//! the store then refuses it. The evidence is in
//! `research/work-items/RE-010-node115-exchange-global-vote` and
//! `RE-012-i11360-scheduled-freeze`.

use action_wire::Address;
#[cfg(test)]
use action_wire::user::ContainerMode;
use action_wire::user::nested::global::GlobalVote;
use exchange::global_actions::{GlobalActionError, schedule_freeze};
use exchange::global_vote::{GlobalVotes, Support, VoteError};
use global_constants::ChainName;
use node115_staking::SnapshotStore;

use crate::l1_validators::L1Validators;
use crate::ledgers::{put, take};

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Freeze {
    votes: GlobalVotes,
    /// `scheduled_freeze_height`, Exchange `+0x10e8`.
    pub height: Option<u64>,
}

type Row = (Vec<u8>, (Vec<[u8; 32]>, Vec<Address>));

impl Freeze {
    /// All zero bytes for the default.
    pub fn encode(&self) -> Vec<u8> {
        let row = |(proposal, support): (&[u8], &Support)| -> Row {
            let validators = support.validators.iter().copied().collect();
            (proposal.to_vec(), (validators, support.listed.iter().copied().collect()))
        };
        let mut out = Vec::new();
        put(&mut out, self.votes.proposals().map(row).collect::<Vec<_>>());
        put(&mut out, self.height);
        out
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let row = |(proposal, (validators, listed)): Row| {
            let validators = validators.into_iter().collect();
            (proposal, Support { validators, listed: listed.into_iter().collect() })
        };
        let votes = GlobalVotes::from_proposals(take::<Vec<Row>>(input)?.into_iter().map(row));
        Ok(Self { votes, height: take(input)? })
    }

    #[cfg(test)]
    pub fn sample() -> Self {
        let support = Support { validators: [[88; 32], [89; 32]].into(), listed: [[90; 20]].into() };
        let proposal = GlobalVote::G(91).encode(ContainerMode::Map).expect("a short vote");
        Self { votes: GlobalVotes::from_proposals([(proposal, support)]), height: Some(92) }
    }

    /// `Err` is a #115 tag. A success does not say whether the vote decided.
    /// `height` is that of the block with the vote.
    pub fn vote(
        &mut self,
        validators: &L1Validators,
        chain: ChainName,
        height: u64,
        signer: Address,
        freeze: u64,
    ) -> Result<(), u16> {
        let epoch = validators.epoch();
        let mut snapshots = SnapshotStore::new(epoch.as_ref().map_or(0, |epoch| epoch.epoch));
        epoch.into_iter().for_each(|epoch| snapshots.insert_snapshot(epoch));
        let decided = self.votes.select(chain as u8, &snapshots, signer, &GlobalVote::G(freeze));
        let tag = |error: VoteError| error.status().expect("a height is short");
        if decided.map_err(tag)? {
            schedule_freeze(&mut self.height, height, freeze)
                .map_err(|error: GlobalActionError| error.status().expect("a refusal has a tag"))?;
        }
        Ok(())
    }
}

/// The height of a vote for `G`. `None` for the other choices.
pub(crate) fn freeze_height(action: &[u8]) -> Option<u64> {
    match GlobalVote::decode(action)? {
        GlobalVote::G(height) => Some(height),
        _ => None,
    }
}

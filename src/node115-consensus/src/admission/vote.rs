//! Signed vote admission, node #115 0x27865d0.
use super::{Address, AdmissionPrimitives, Context, Signature, StakeSetProvider};
use crate::wire_codec::VoteSigningPayload;

const DIGEST_VARIANT_VOTE: u64 = 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedVote {
    pub vote: VoteSigningPayload,
    pub signature: Signature,
}

/// Failures in the order in which they are checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VoteAdmissionError {
    /// The history has no stakes for the vote's validator set round (tag 0x28).
    MissingStakeSet { round: u64 },
    /// No stake, or the signature is not the voter's (tag 1).
    InvalidSigner,
    /// Tag 0.
    HardforkMismatch { observed: [u64; 2], current: [u64; 2] },
    /// Tag 0x2d. The three rounds are stored in this order.
    OutOfOrder { round: u64, parent_round: u64, validator_set_round: u64 },
}

/// Returns the vote unchanged if its signer has stake, the hardfork matches and
/// `hardfork_round <= validator_set_round <= parent_round < round`.
pub fn admit_signed_vote<S: StakeSetProvider, P: AdmissionPrimitives>(
    signed: SignedVote,
    ctx: &Context,
    stakes: &S,
    primitives: &P,
) -> Result<SignedVote, VoteAdmissionError> {
    let vote = &signed.vote;
    let set = stakes
        .stake_set(ctx, vote.validator_set_round)
        .ok_or(VoteAdmissionError::MissingStakeSet { round: vote.validator_set_round })?;
    let voter: &Address = &vote.voter;
    if !set.stakes.contains(voter) {
        return Err(VoteAdmissionError::InvalidSigner);
    }
    let bytes = vote.encode_signing_bytes().expect("vote encoding allocation failed");
    let digest = primitives.digest_payload(DIGEST_VARIANT_VOTE, &bytes[1..]);
    if primitives.recover(&signed.signature, &digest).as_ref() != Some(voter) {
        return Err(VoteAdmissionError::InvalidSigner);
    }
    let observed = [vote.hardfork_version, vote.hardfork_round];
    if observed != ctx.pair {
        return Err(VoteAdmissionError::HardforkMismatch { observed, current: ctx.pair });
    }
    if vote.validator_set_round > vote.parent_round
        || vote.hardfork_round > vote.validator_set_round
        || vote.parent_round >= vote.round
    {
        return Err(VoteAdmissionError::OutOfOrder {
            round: vote.round,
            parent_round: vote.parent_round,
            validator_set_round: vote.validator_set_round,
        });
    }
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nested_certificate::{
        signer::{SignaturePrimitives, VoteFrame},
        stake::{StakeMap, StakeSet},
    };
    use std::collections::BTreeSet;

    const VOTER: Address = [5; 20];
    const CTX: Context = Context { pair: [3, 10], quorum_fraction_bits: 0 };

    struct At(u64, StakeSet);
    impl StakeSetProvider for At {
        fn stake_set(&self, _: &Context, round: u64) -> Option<&StakeSet> {
            (round == self.0).then_some(&self.1)
        }
    }
    struct Recovers(Option<Address>);
    impl SignaturePrimitives for Recovers {
        fn digest(&self, _: u64, _: &VoteFrame) -> [u8; 32] {
            unreachable!("votes use the message digest")
        }
        fn recover(&self, _: &Signature, _: &[u8; 32]) -> Option<Address> {
            self.0
        }
    }
    impl AdmissionPrimitives for Recovers {
        fn digest_payload(&self, variant: u64, _: &[u8]) -> [u8; 32] {
            assert_eq!(variant, 1);
            [0; 32]
        }
    }

    fn admit(
        pair: [u64; 2],
        [set_round, parent_round, round]: [u64; 3],
        known: u64,
        recovered: Option<Address>,
        staker: Address,
    ) -> Result<(), VoteAdmissionError> {
        let set = StakeSet {
            stakes: StakeMap::tree([(staker, 1)]),
            validators: BTreeSet::from([staker]),
            validator_count: 1,
        };
        let signed = SignedVote {
            vote: VoteSigningPayload {
                voter: VOTER,
                hardfork_version: pair[0],
                hardfork_round: pair[1],
                round,
                parent_round,
                validator_set_round: set_round,
                block_hash: [9; 32],
            },
            signature: [0; 65],
        };
        let admitted = admit_signed_vote(signed.clone(), &CTX, &At(known, set), &Recovers(recovered))?;
        assert_eq!(admitted, signed);
        Ok(())
    }

    #[test]
    fn rounds_are_ordered_with_one_strict_step() {
        let check = |rounds: [u64; 3]| admit([3, 10], rounds, rounds[0], Some(VOTER), VOTER);
        assert_eq!(check([10, 10, 11]), Ok(()));
        assert_eq!(check([11, 12, 14]), Ok(()));
        for rounds in [[9, 10, 11], [12, 11, 13], [10, 11, 11], [10, 12, 11]] {
            let [validator_set_round, parent_round, round] = rounds;
            assert_eq!(
                check(rounds),
                Err(VoteAdmissionError::OutOfOrder { round, parent_round, validator_set_round })
            );
        }
    }

    #[test]
    fn earlier_checks_win() {
        use VoteAdmissionError::*;
        let bad = [10, 12, 11];
        let mismatch = HardforkMismatch { observed: [3, 9], current: [3, 10] };
        assert_eq!(admit([3, 9], bad, 99, None, VOTER), Err(MissingStakeSet { round: 10 }));
        assert_eq!(admit([3, 9], bad, 10, None, VOTER), Err(InvalidSigner));
        assert_eq!(admit([3, 9], bad, 10, Some([6; 20]), VOTER), Err(InvalidSigner));
        assert_eq!(admit([3, 9], bad, 10, Some(VOTER), [6; 20]), Err(InvalidSigner));
        assert_eq!(admit([3, 9], bad, 10, Some(VOTER), VOTER), Err(mismatch));
    }
}

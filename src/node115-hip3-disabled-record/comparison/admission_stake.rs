// Existing-asset resume has no additional stake unit (selector 4).
// Resolve the account snapshot only after permission and asset lookup.
use exchange::stake_requirement::{
    check_stake_requirement, Chain, StakeCheckOutcome, UserStakeSnapshot,
};

fn resume_with_stake<'a>(
    exchange: &mut ExchangeCh7c0,
    coin: String,
    caller: [u8; 20],
    schema_for: impl Fn(&Clearinghouse) -> &'a HaltSchema,
    chain: Chain,
    snapshot_for: impl FnOnce(&ExchangeCh7c0, [u8; 20]) -> UserStakeSnapshot,
    output: &mut [u8; 128],
) -> Result<Option<String>, HaltAdmissionError> {
    admitted_resume(
        exchange,
        coin,
        caller,
        schema_for,
        |state, who, selector| {
            assert_eq!(selector, 4);
            let snapshot = snapshot_for(state, who);
            assert_eq!(who, snapshot.user);
            let tag = match check_stake_requirement(chain, &snapshot, None) {
                StakeCheckOutcome::Ok { tag, .. } | StakeCheckOutcome::Rejected { tag, .. } => tag,
            };
            // Only the low word is defined for these gate results.
            let mut reply = [0; 112];
            reply[..2].copy_from_slice(&tag.to_le_bytes());
            reply
        },
        output,
    )
}

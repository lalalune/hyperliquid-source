//! Drop glue of the votes and of their parts, asked for by name (as RE-005-i3912-vote-drop-options/build.sh, mode "oracle").
use node115_alt_trading_action_deserialize::{outcome::OutcomeDeployOperation, types, unvalidated::Unvalidated, validator, vote_global::*, Action};
use std::{hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(drop_in_place::<VoteGlobalAction> as *const ());
    black_box(drop_in_place::<ValidatorL1VoteAction> as *const ());
    black_box(drop_in_place::<validator::CValidatorProfile> as *const ());
    black_box(drop_in_place::<Option<ValidatorL1VoteAction>> as *const ());
    black_box(drop_in_place::<Option<Unvalidated<types::DecimalString>>> as *const ());
    black_box(drop_in_place::<UnvalidatedReferenceOracleConfigChange> as *const ());
    black_box(drop_in_place::<OutcomeDeployOperation> as *const ());
    black_box(drop_in_place::<types::MultiSigPayload> as *const ());
    black_box(drop_in_place::<Action> as *const ());
}

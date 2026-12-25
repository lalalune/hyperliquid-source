//! Callees with windows or work items of their own. Only the calls are compared.
use crate::{error::Error, vote::{Address, OutcomeDeployOperation, ValidatorL1VoteAction}, *};
use std::collections::BTreeSet;

macro_rules! outside {
    ($($name:ident $far:ident ($($a:ident: $t:ty),*) $(-> $r:ty)?;)*) => {
        unsafe extern "Rust" { $( safe fn $far($($a: $t),*) $(-> $r)?; )* }
        $( #[inline(never)] pub fn $name($($a: $t),*) $(-> $r)? { $far($($a),*) } )*
    };
}
outside! {
    bridge_ready far_bridge_ready (b: &mut Bridge, s: &Stakes, v: &&BTreeSet<Address>) -> Vec<Ready>;
    prune_a far_prune_a (t: &mut TrackerA, h: &State, s: &Stakes, v: &&BTreeSet<Address>);
    prune_b far_prune_b (t: &mut TrackerB, h: &State, s: &Stakes, v: &&BTreeSet<Address>);
    votes_ready far_votes_ready (t: &mut VoteRounds, s: &VoteStakes, v: &&BTreeSet<Address>) -> Vec<((), (Signers, Signers, ()))>;
    apply far_apply (a: ValidatorL1VoteAction, s: &mut State) -> Result<(), Error>;
    clone_operation far_clone_operation (o: &OutcomeDeployOperation) -> OutcomeDeployOperation;
}

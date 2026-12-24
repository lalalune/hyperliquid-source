//! 0x2df4850: release of the polled result of the page-row task. MIT, independently written.
//! NodeError is the established layout of RE-012-node115-gossip-error-ownership (crate `error`).
pub mod join {
    use std::any::Any;
    /// Layout of tokio's JoinError: the optional panic payload, then the non-zero task id.
    pub struct JoinError { pub repr: Repr, pub id: std::num::NonZeroU64 }
    pub enum Repr { Cancelled, Panic(Box<dyn Any + Send>) }
    /// EVM key-value page rows: two owned byte slices each.
    pub type Rows = Vec<(Box<[u8]>, Box<[u8]>)>;
}
pub mod polled {
    use super::join::*;
    use error::NodeError;
    use std::{ptr::drop_in_place, task::Poll};
    pub type Polled = Poll<Result<Result<Rows, NodeError>, JoinError>>;
    #[inline(never)]
    pub fn glue() -> usize { drop_in_place::<Polled> as usize }
}
/// Other users of the error glue. They keep it out of line, as in the node.
pub mod users {
    use super::join::Rows;
    use error::{ConsensusError, NodeError};
    use std::{ptr::drop_in_place, task::Poll};
    #[inline(never)]
    pub fn glue() -> usize {
        drop_in_place::<NodeError> as usize ^ drop_in_place::<Poll<Result<Rows, NodeError>>> as usize
            ^ drop_in_place::<Result<u64, NodeError>> as usize ^ drop_in_place::<ConsensusError> as usize
    }
    #[inline(never)]
    pub fn report(err: NodeError) -> ! { panic!("error loading gossip config for non-validator: {err}") }
}
/// Not part of the claim. This unrelated code only changes how rustc groups modules into codegen
/// units; without it the NodeError glue is inlined and the function is 417 bytes, not 305.
pub mod neighbour {
    pub struct Watch { pub name: String, pub limit: f64 }
    pub enum Rule { Fod(Watch), File(Watch), Run(Watch) }
    #[inline(never)]
    pub fn rules() -> Vec<Rule> {
        let mut rules = vec![Rule::Fod(Watch { name: "/tmp/zip_and_upload_ren".to_string(), limit: 1800.0 })];
        rules.extend(vec![]);
        rules
    }
}
#[inline(never)]
pub fn keep() -> usize {
    polled::glue() ^ users::glue() ^ neighbour::rules().len() ^ users::report as usize
}

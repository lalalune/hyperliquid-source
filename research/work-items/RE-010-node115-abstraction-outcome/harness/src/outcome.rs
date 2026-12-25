//! Outcome actions.
use crate::abstraction::apply;
use crate::state::Exchange;
use base_l1::{Plan, Status, User};
/// 0x28fbb90
pub fn settle(user: &User, s: &mut Exchange, plan: Result<Option<Plan>, Status>) -> Result<(), Status> {
    match plan? { Some(plan) => apply(s, user, plan), None => Ok(()) }
}
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }

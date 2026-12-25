//! Outcome actions.
use crate::state::State;
use base::{Plan, Status, User};
use std::hint::black_box;
/// 0x57a44a0
pub fn settle<const GAP: usize>(user: &User, s: &mut State<GAP>, plan: Result<Option<Plan>, Status>) -> Result<(), Status> {
    match plan? { Some(plan) => apply(s, user, plan), None => Ok(()) }
}
/// 0x555ad20, not modelled.
#[inline(never)]
pub fn apply<const GAP: usize>(s: &mut State<GAP>, user: &User, plan: Plan) -> Result<(), Status> { if black_box(false) { panic!() } black_box((s, user, &plan)); black_box(Ok(())) }
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }

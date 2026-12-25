//! The lending health of a user before and after an operation.
use crate::state::*;
use base_l1::*;
use std::hint::black_box;

pub const SYSTEM: User = User([0xbb; 20]);

/// 0x2bbc750, not modelled: only its signature and that it can unwind.
#[inline(never)]
pub fn health(user: &UserState, reserves: &[u64; 4], meta: &[u64; 4], flag: bool) -> Result<Health, E> {
    if black_box(false) { panic!() }
    black_box((user, reserves, meta, flag));
    if black_box(false) { Err(black_box(E::E3)) } else { Ok(black_box(Health([1; 6]))) }
}
/// Neither generic nor `#[inline]`: rustc keeps the call and LLVM inlines it.
fn net_of(base: &Base, state: &UserState, user: &User) -> Result<i64, E> {
    let health = health(state, &base.reserves, &base.meta, false)?;
    Ok(health.net(user))
}
/// 0x2a8a360, 0x55a22c0, 0x55a2550: a copy of the state of the user and the net value of it.
#[inline(never)]
fn snapshot<const N: usize, const C: usize>(s: &State<N, C>, user: &User) -> Result<(UserState, i64), E> {
    let state = s.base.users.get(*user).clone();
    let net = net_of(&s.base, &state, user)?;
    Ok((state, net))
}
/// 0x2a8a000: enters the user in the set of negative users if the net value is below zero and fell.
#[inline(never)]
fn mark<const N: usize, const C: usize>(s: &mut State<N, C>, user: &User, _before: UserState, limit: i64) -> Result<(), E> {
    let net = net_of(&s.base, s.base.users.get(*user), user)?;
    if net < 0 && net < limit {
        if *user == SYSTEM { return Ok(()); }
        s.negative.insert(*user);
    }
    Ok(())
}
/// 0x2a89500, 0x55a07e0, 0x55a12e0, not modelled: only the signature and that the two rows of the plan are moved on.
/// In the same codegen unit as its caller, so that LLVM knows that it does not keep the pointer to the plan.
#[inline(never)]
fn apply<const N: usize, const C: usize>(s: &mut State<N, C>, user: &User, token: u64, op: Op, plan: Plan, report: bool) {
    black_box((&mut *s, user, token, op, report, plan.amount, plan.pays));
    let Update { reserve, state, token, user } = plan.update;
    reserve.store(token);
    state.store(user);
}
/// Runs a change of the user's lending state between the two steps.
fn checked<const N: usize, const C: usize, F: FnOnce(&mut State<N, C>)>(s: &mut State<N, C>, user: &User, change: F) -> Result<(), E> {
    let (state, net) = snapshot(s, user)?;
    change(s);
    mark(s, user, state, net)
}
/// 0x2a892f0, 0x55a03c0, 0x55a05d0
#[inline(never)]
fn operate<const N: usize, const C: usize>(s: &mut State<N, C>, user: &User, token: u64, op: Op, plan: Plan, report: bool) -> Result<(), E> {
    checked(s, user, |s| apply(s, user, token, op, plan, report))
}
/// Stands for the other callers, in the same codegen unit.
#[inline(never)]
fn inner<const N: usize, const C: usize>(s: &mut State<N, C>) {
    for user in black_box([User([1; 20]); 2]) {
        if let Ok((state, net)) = snapshot(s, black_box(&user)) { black_box(mark(s, &user, state, net + 1).is_ok()); }
        let plan = black_box(Plan { update: Update { reserve: Reserve(None, [0; 20]), state: NOBODY.clone(), token: 1, user }, amount: 0, pays: true });
        black_box(operate(s, &user, black_box(1), black_box(Op::A), plan, black_box(true)).is_ok());
    }
    if let Ok((state, net)) = snapshot(s, black_box(&SYSTEM)) { black_box(mark(s, &SYSTEM, state, net).is_ok()); }
}
/// `snapshot` of the first layout is also used through a pointer: then its result pointer stays in `rax`.
pub fn run() {
    let s = unsafe { black_box(std::ptr::NonNull::<Main>::dangling()).as_mut() };
    inner(s);
    black_box(snapshot as fn(&Main, &User) -> Result<(UserState, i64), E>);
    black_box(health(black_box(&NOBODY), &s.base.reserves, &s.base.meta, black_box(true)).is_ok());
    inner(unsafe { black_box(std::ptr::NonNull::<Second>::dangling()).as_mut() });
    inner(unsafe { black_box(std::ptr::NonNull::<Third>::dangling()).as_mut() });
    // Other users of the owning iterator, so that its step stays a function.
    type B = std::collections::BTreeMap<u64, Balance>;
    black_box((|m: B| m.into_iter().map(|(k, _)| k).sum::<u64>()) as fn(B) -> u64);
    black_box((|m: B| m.into_iter().map(|(_, v)| v.0[0]).fold(0, u64::wrapping_add)) as fn(B) -> u64);
}

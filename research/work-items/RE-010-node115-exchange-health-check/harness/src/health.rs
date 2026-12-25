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
impl<const N: usize, const C: usize> State<N, C> {
    /// 0x2a8a360, 0x55a22c0, 0x55a2550: a copy of the state of the user and the net value of it.
    #[inline(never)]
    fn snapshot(&self, user: &User) -> Result<(UserState, i64), E> {
        let state = self.base.users.get(*user).clone();
        let net = net_of(&self.base, &state, user)?;
        Ok((state, net))
    }
    /// 0x2a8a000: enters the user in the set of negative users if the net value is below zero and fell.
    #[inline(never)]
    fn mark(&mut self, user: &User, _before: UserState, limit: i64) -> Result<(), E> {
        let net = net_of(&self.base, self.base.users.get(*user), user)?;
        if net < 0 && net < limit {
            if *user == SYSTEM { return Ok(()); }
            self.negative.insert(*user);
        }
        Ok(())
    }
    /// Stands for the callers in the same codegen unit.
    #[inline(never)]
    pub fn inner(&mut self) {
        for user in black_box([User([1; 20]); 2]) {
            if let Ok((state, net)) = self.snapshot(black_box(&user)) { black_box(self.mark(&user, state, net + 1).is_ok()); }
        }
        if let Ok((state, net)) = self.snapshot(black_box(&SYSTEM)) { black_box(self.mark(&SYSTEM, state, net).is_ok()); }
    }
}
/// Stands for the callers of 0x2a8a360 in other codegen units: with them its result pointer stays in `rax`.
pub fn outer(s: &mut Main) {
    let u = black_box(User([1; 20]));
    if let Ok((state, net)) = s.snapshot(black_box(&u)) { black_box(s.mark(&u, state, net + 1).is_ok()); }
}
pub fn run() {
    let s = unsafe { black_box(std::ptr::NonNull::<Main>::dangling()).as_mut() };
    s.inner();
    outer(s);
    black_box(health(black_box(&NOBODY), &s.base.reserves, &s.base.meta, black_box(true)).is_ok());
    unsafe { black_box(std::ptr::NonNull::<Second>::dangling()).as_mut() }.inner();
    unsafe { black_box(std::ptr::NonNull::<Third>::dangling()).as_mut() }.inner();
    // Other users of the owning iterator, so that its step stays a function.
    type B = std::collections::BTreeMap<u64, Balance>;
    black_box((|m: B| m.into_iter().map(|(k, _)| k).sum::<u64>()) as fn(B) -> u64);
    black_box((|m: B| m.into_iter().map(|(_, v)| v.0[0]).fold(0, u64::wrapping_add)) as fn(B) -> u64);
}

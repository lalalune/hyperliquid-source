//! A request wrapper that admits the last account classes only within two per-period limits.
#![allow(dead_code, improper_ctypes)]
mod gate;
mod inner;
mod types;
use inner::*;
use std::hint::black_box;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(always)]
fn allowed(s: &State, user: User) -> (bool, Class) {
    let class = s.accounts.get(&user).unwrap_or(unsafe { &DEFAULT }).class;
    (gate::allowed(s, class), class)
}

#[inline(always)]
fn admit(s: &mut State, u: User) -> bool {
    let now = s.now;
    let c = s.counters.entry(u).or_default();
    let l = s.limits;
    let first = unsafe { record(&mut c.first, &now, l.first_period, l.first_limit) };
    let second = unsafe { record(&mut c.second, &now, l.second_period, l.second_limit) };
    if !first && !second {
        return false;
    }
    c.admitted = c.admitted.saturating_add(1);
    true
}

pub fn deposit(s: &mut State, user: &User, v: &Deposit) -> Reply {
    let stamp = s.stamp;
    (!s.enabled).then_some(Error::Disabled).map_or(Ok(()), Err)?;
    let mut z: Option<(u64, u64)> = None;
    let u = *user;
    let (ok, class) = allowed(s, u);
    if ok {
        return deposit_inner(user, v, s);
    }
    if !admit(s, u) {
        return Err(Error::Limited);
    }
    s.limited = s.limited.saturating_add(1);
    begin(s, &u, stamp, false, stamp, &mut z, class == Class::E);
    let r = deposit_inner(user, v, s);
    if class == Class::E {
        end(s, &u, stamp, false, stamp);
    } else {
        s.unlimited = s.unlimited.saturating_add(1);
        let c = s.counters.entry(u).or_default();
        c.finished = c.finished.saturating_add(1);
    }
    r
}

#[inline(always)]
fn check(b: bool, e: Error) -> Result<(), Error> {
    if b { Ok(()) } else { Err(e) }
}

fn main() {
    black_box(deposit as *const ());
}

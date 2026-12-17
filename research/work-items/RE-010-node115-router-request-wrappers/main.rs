//! Router wrappers around request handlers. `T` selects the direct or the timed copy.
#![allow(dead_code, improper_ctypes)]
mod types;
mod far;
mod near;
use far::*;
use near::*;
use std::hint::black_box;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn amount(a: u64) -> Result<u64, Error> {
    if a < LIMIT { Ok(a) } else { Err(Error::Amount(a)) }
}

pub fn reserve<const T: bool>(v: &Reserve, user: &Key, s: &mut State) -> Reply {
    let a = amount(v.amount)?;
    if let Err(e) = reserve_inner::<T>(s, user, a, &v.rest) { return Err(e); }
    Ok(Resp::Done)
}

pub fn vote_global<const T: bool>(v: &Global, user: &Key, s: &mut State) -> Reply {
    let copy = copy_global::<T>(v);
    Ok(Resp::Flag(vote_inner::<T>(s, user, copy)?))
}

pub fn distribute<const T: bool>(v: &Distribute, user: &Key, s: &mut State) -> Reply {
    let key = v.key;
    let a = amount(v.amount)?;
    if let Err(e) = distribute_inner::<T>(s, user, key, a) { return Err(e); }
    Ok(Resp::Done)
}

pub fn delegate<const T: bool>(v: &Delegate, user: &Key, s: &mut State) -> Reply {
    let key = v.key;
    let a = amount(v.amount)?;
    if let Err(e) = delegate_inner::<T>(s, user, key, a, v.undelegate) { return Err(e); }
    Ok(Resp::Done)
}

pub fn gov_vote<const T: bool>(v: &GovVote, user: &Key, s: &mut State) -> Reply {
    if s.mode == 3 {
        return Err(Error::Mode);
    }
    unsafe { gov_vote_inner(&mut s.staking, user, v.hash, v.vote, s.clock) }?;
    Ok(Resp::Done)
}

pub fn link<const T: bool>(v: &Link, user: &Key, s: &mut State) -> Reply {
    if v.finish {
        unsafe { link_finish(&mut s.links, Pair(*user, v.key)) }?;
    } else {
        link_start::<T>(s, Pair(v.key, *user))?;
    }
    Ok(Resp::Done)
}

pub fn finalized<const T: bool>(v: &Finalized, user: &Key, s: &mut State) -> Reply {
    unsafe { finalized_inner(&mut s.sets, v.clone(), user, &mut s.bridge) }?;
    Ok(Resp::Done)
}

pub fn csigner<const T: bool>(v: &u8, user: &Key, s: &mut State) -> Reply {
    let mode = s.mode;
    let user = *user;
    if !unsafe { is_validator(&s.staking, mode, user) } {
        return Err(Error::NotValidator);
    }
    unsafe { csigner_inner(&mut s.staking, mode, s.clock, user, v) }?;
    Ok(Resp::Done)
}

pub fn stream<const T: bool>(v: &Stream, user: &Key, s: &mut State) -> Reply {
    stream_inner::<T>(s, *user, copy(&v.name))?;
    Ok(Resp::Done)
}

macro_rules! keep {
    ($($f:ident)*) => { $( black_box($f::<false> as *const ()); black_box($f::<true> as *const ()); )* };
}
fn main() {
    keep!(reserve vote_global distribute delegate gov_vote link finalized csigner stream);
}

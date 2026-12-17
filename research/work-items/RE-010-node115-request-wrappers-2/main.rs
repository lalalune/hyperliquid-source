//! Request wrappers and one key selector. `T` selects the direct or the timed copy.
#![allow(dead_code, improper_ctypes)]
mod inner;
mod types;
use inner::*;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::mem::MaybeUninit;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(always)]
fn allowed(s: &State, user: User) -> bool {
    let class = account(s, user).class;
    if class == 4 { s.portfolio } else { u8::from(class < 3) | s.unified != 0 }
}

// Names of 101 bytes or more are refused. Written in place, `min` gives the node's
// `cmp 0x65; jb`. A plain comparison gives `cmp 0x64; jbe`.

pub fn display_name<const T: bool>(v: &Name, user: &User, s: &mut State) -> Reply {
    if v.0.len().min(101) == 101 {
        return Err(Error::Long(&v.0));
    }
    let name = copy(&v.0);
    if let Err(e) = display_inner::<T>(s, user, name) {
        return Err(e);
    }
    Ok(Resp::Done)
}

pub fn sub_spot_transfer(v: &SubSpotTransfer, user: &User, s: &mut State) -> Reply {
    if s.halted {
        return Err(Error::Halted);
    }
    class_check(allowed(s, *user) && allowed(s, v.sub))?;
    sub_spot_inner(s, user, v)?;
    Ok(Resp::Done)
}

#[inline(always)]
fn class_check(ok: bool) -> Check {
    if ok { Ok(()) } else { Err(Error::Class) }
}

pub fn sign_validators<const T: bool>(v: &SignValidators, user: &User, s: &mut State) -> Reply {
    let mode = s.mode;
    unsafe { sign_inner(&mut s.sets, mode, user, v.clone(), &mut s.bridge) }?;
    Ok(Resp::Done)
}

pub fn l1_status_timed(v: &Status, user: &User, s: &mut State) -> Reply {
    if !s.validators.contains(user) {
        return Err(Error::NotSigner);
    }
    let map = &mut s.statuses;
    let entry = Entry { clock: s.clock, status: *v };
    insert::<true>(map, *user, entry);
    Ok(Resp::Done)
}

/// The direct copy does not return the output pointer in `rax`, so it takes it as an argument.
pub fn l1_status_direct(out: &mut MaybeUninit<Reply>, v: &Status, user: &User, s: &mut State) {
    if !s.validators.contains(user) {
        *out = MaybeUninit::new(Err(Error::NotSigner));
        return;
    }
    let map = &mut s.statuses;
    let entry = Entry { clock: s.clock, status: *v };
    insert::<false>(map, *user, entry);
    *out = MaybeUninit::new(Ok(Resp::Done));
}

pub fn liquidator_keys(dex: &String, s: &State) -> Result<BTreeSet<Key>, Error> {
    if dex.len().min(101) == 101 {
        return Err(Error::Long(dex));
    }
    let index = unsafe { find_dex(&s.universe, dex.as_ptr(), dex.len()) }?[10];
    let mut keys = BTreeSet::new();
    keys.insert(Key::Dex(index));
    Ok(keys)
}

// Other users of the shared B-tree helpers, so that they stay out of line.
#[inline(never)]
fn clone_map(v: &SignValidators) -> SignValidators { v.clone() }
#[inline(never)]
fn insert_key(keys: &mut BTreeSet<Key>, key: Key) -> bool { keys.insert(key) }
#[inline(never)]
fn release(keys: BTreeSet<Key>) { drop(keys) }

fn main() {
    black_box((display_name::<false> as *const (), display_name::<true> as *const ()));
    black_box((sub_spot_transfer as *const (), sign_validators::<false> as *const ()));
    black_box((l1_status_direct as *const (), l1_status_timed as *const (), liquidator_keys as *const ()));
    black_box((clone_map as *const (), insert_key as *const (), release as *const ()));
}

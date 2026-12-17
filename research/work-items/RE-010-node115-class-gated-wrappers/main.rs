//! Request wrappers that read the user's account class.
//! `--cfg recording` selects the recording router's state layout, and `--cfg direct` the direct
//! router's out-of-line account look-up.
#![allow(dead_code, improper_ctypes)]
mod gate;
mod inner;
mod types;
use inner::*;
use std::hint::black_box;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Same check as `gate::short`, inlined earlier. The node mixes both forms.
#[inline(always)]
fn short(text: &String) -> Check {
    if text.len().min(101) == 101 { Err(Error::Long(text)) } else { Ok(()) }
}

#[inline(always)]
fn limited(amount: u64) -> Result<u64, Error> {
    if amount < u64::MAX / 20 { Ok(amount) } else { Err(Error::Amount(amount)) }
}

pub fn deploy(v: &Deploy, user: &User, s: &mut State) -> Reply {
    gate::class(s, *user)?;
    deploy_inner(s, user, convert(v))
}

pub fn class_transfer(v: &ClassTransfer, user: &User, s: &mut State) -> Reply {
    let amount = limited(v.amount)?;
    gate::class(s, *user)?;
    class_transfer_inner(s, user, amount, v.flag)?;
    Ok(Resp::Done)
}

pub fn sub_transfer(v: &SubTransfer, user: &User, s: &mut State) -> Reply {
    gate::class(s, *user)?;
    gate::class(s, v.sub)?;
    sub_inner(s, user, v)?;
    Ok(Resp::Done)
}

pub fn usd_send(v: &UsdSend, user: &User, s: &mut State) -> Reply {
    gate::class(s, *user)?;
    gate::short(&v.destination)?;
    let destination = gate::copy(&v.destination);
    // The amount is checked while the arguments are built, after the copy.
    usd_inner(s, user, destination, gate::within(&v.amount)?, v.time)?;
    Ok(Resp::Done)
}

pub fn sub_spot_transfer(v: &SubSpotTransfer, user: &User, s: &mut State) -> Reply {
    if s.halted {
        return Err(Error::Halted);
    }
    gate::class(s, *user)?;
    gate::class(s, v.sub)?;
    sub_spot_inner(s, user, v)?;
    Ok(Resp::Done)
}

pub fn send_asset(v: &SendAsset, user: &User, s: &mut State) -> Reply {
    gate::class(s, *user)?;
    gate::short(&v.destination)?;
    let destination = unsafe { parse(v.destination.as_ptr(), v.destination.len()) }.map_err(|_| Error::Address)?;
    short(&v.first)?;
    if gate::fits(&v.second) {
        send_inner(s, user, destination, &v.first, &v.second, Some(v.number))
    } else {
        return Err(Error::Long(&v.second));
    }?;
    Ok(Resp::Done)
}

fn main() {
    black_box((deploy as *const (), class_transfer as *const ()));
    black_box((sub_spot_transfer as *const (), send_asset as *const ()));
    black_box((sub_transfer as *const (), usd_send as *const ()));
    // A caller without a number keeps the option's tag as an argument.
    let s: &mut State = black_box(unsafe { &mut *std::ptr::dangling_mut() });
    let _ = black_box(send_inner(s, &[0; 20], [0; 20], "", &String::new(), None));
}

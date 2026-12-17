#![allow(dead_code)]
use chrono::{NaiveDateTime, TimeDelta};
use dd_support::{saturating_add, Address, OutcomeTracker, SmallMap, StakeInfo, StakeState};
use std::any::Any;
use std::collections::VecDeque;
use std::hint::black_box;
use std::time::Duration;

#[repr(u16)]
pub enum Error {
    First = 0,
    Boxed(Box<dyn Any + Send>) = 0x3d,
    Owned(String, String, Vec<u128>) = 0xf0,
    Pad([u128; 6]) = 0xf1,
    Frozen = 0x108,
    OutcomeErr(&'static str) = 0x191,
    DisabledFeature(u8) = 0x193,
    Last = 0x1a1,
}

#[repr(C)]
pub struct DeployerInfo {
    pub pad: [u64; 8],
    pub stake_time: NaiveDateTime,
    pub tail: u32,
}

#[repr(C)]
pub struct Exchange<const PAD: usize> {
    pub head: [u8; 0x60],
    pub cur_time: NaiveDateTime,
    pub pad0: [u8; 0x6c],
    pub tracker: OutcomeTracker,
    pub pad1: [u8; 0x68],
    pub stake_map: SmallMap<Address, StakeInfo>,
    pub pad2: [u8; 0x70],
    pub flag_2a8: bool,
    pub pad3: [u8; PAD],
    pub flag_end: bool,
}

unsafe extern "Rust" {
    fn lookup_deployer<'a>(
        user: &Address,
        tracker: &'a OutcomeTracker,
    ) -> Result<(Address, &'a DeployerInfo), Error>;
    fn duration_from_secs_f64(secs: f64) -> Duration;
}

#[inline]
fn deactivate_stake(map: &mut SmallMap<Address, StakeInfo>, deployer: Address) {
    if let Some(stake) = map.get_mut(&deployer) {
        if stake.state == StakeState::Active {
            stake.state = StakeState::Inactive;
        }
    }
}

#[inline(never)]
pub fn disable_outcome_deployer<const PAD: usize>(
    ex: &mut Exchange<PAD>,
    user: &Address,
) -> Result<(), Error> {
    if ex.flag_end {
        return Err(Error::Frozen);
    }
    if ex.flag_2a8 {
        return Err(Error::DisabledFeature(7));
    }
    let (deployer, info) = unsafe { lookup_deployer(user, &ex.tracker) }?;
    let stake_time = info.stake_time;
    let now = ex.cur_time;
    let delta_ns = unsafe { duration_from_secs_f64(183.0 * 86_400.0) }
        .as_nanos()
        .min(i64::MAX as u128) as i64;
    let deadline = saturating_add(&stake_time, TimeDelta::nanoseconds(delta_ns));
    if !(now > deadline) {
        Err(Error::OutcomeErr("min staking duration not met"))
    } else if ex.tracker.has_active_outcomes(deployer) {
        Err(Error::OutcomeErr("deployer has active outcomes"))
    } else {
        deactivate_stake(&mut ex.stake_map, deployer);
        Ok(())
    }
}

fn main() {
    let mut ex0 = Box::new(Exchange::<{ 0x4e1c - 0x2a9 }> {
        head: [0; 0x60],
        cur_time: NaiveDateTime::MIN,
        pad0: [0; 0x6c],
        tracker: OutcomeTracker { pad: [0; 0x90], outcomes: indexmap::IndexMap::new() },
        pad1: [0; 0x68],
        stake_map: SmallMap::Small(VecDeque::new()),
        pad2: [0; 0x70],
        flag_2a8: false,
        pad3: [0; 0x4e1c - 0x2a9],
        flag_end: false,
    });
    let mut ex1 = Box::new(Exchange::<{ 0x42ac - 0x2a9 }> {
        head: [0; 0x60],
        cur_time: NaiveDateTime::MIN,
        pad0: [0; 0x6c],
        tracker: OutcomeTracker { pad: [0; 0x90], outcomes: indexmap::IndexMap::new() },
        pad1: [0; 0x68],
        stake_map: SmallMap::Small(VecDeque::new()),
        pad2: [0; 0x70],
        flag_2a8: false,
        pad3: [0; 0x42ac - 0x2a9],
        flag_end: false,
    });
    let user = black_box([0u8; 20]);
    let _ = black_box(disable_outcome_deployer(&mut ex0, &user));
    let _ = black_box(disable_outcome_deployer(&mut ex1, &user));
    let f0: fn(&mut Exchange<{ 0x4e1c - 0x2a9 }>, &Address) -> Result<(), Error> = disable_outcome_deployer;
    let f1: fn(&mut Exchange<{ 0x42ac - 0x2a9 }>, &Address) -> Result<(), Error> = disable_outcome_deployer;
    black_box((f0, f1));
}

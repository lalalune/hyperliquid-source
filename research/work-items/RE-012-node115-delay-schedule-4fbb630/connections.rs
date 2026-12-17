//! node/src/connections.rs: the delay schedule snapshot at 0x4fbb630.
use crate::profiled_mutex::ProfiledMutex;
use base::{L1Map, TrackedFile};
use std::net::Ipv4Addr;

pub type Ranks = L1Map<Ipv4Addr, u64>;

#[repr(C)]
pub struct DelayConfig {
    pub ranks: Ranks,
    pub enabled: bool,
}

#[repr(C)]
pub struct Schedule {
    pub file: TrackedFile<DelayConfig>,
    pub rest: [u64; 5],
}

pub fn delay_schedule(lock: &ProfiledMutex<Schedule>, local: &u8) -> Option<Ranks> {
    lock.compute(local, move |state, local| {
        state.file.reload_if_changed();
        let config = state.file.value();
        if std::hint::unlikely(config.enabled) || local & 1 != 0 { Some(config.ranks.clone()) } else { None }
    })
}

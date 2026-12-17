//! node/src/gossip_rpc.rs: the task that logs the child peers status when it changes.
//!
//! Edition 2024 and the parking_lot locks matter. Names and the log are stand-ins.
use crate::{opaque, release};
use chrono::{NaiveDateTime, Utc};
use parking_lot::{Mutex, RwLock};
use std::{hint::black_box, net::Ipv4Addr, sync::Arc};

#[derive(Clone, Copy, PartialEq)]
pub struct ChildPeer {
    pub connection_count: usize,
    pub verified: bool,
}

pub type Status = base::L1Map<Ipv4Addr, ChildPeer>;

/// The body of `write` (0x4e3f760) and the fields are not claimed.
pub struct Log([u64; 24]);

impl Log {
    #[inline(never)]
    pub(crate) fn write(&mut self, record: (&str, &Status)) -> NaiveDateTime {
        unsafe { opaque(black_box(&record) as *const _ as *const u8) };
        self.0[0] += 1;
        Utc::now().naive_utc()
    }
}

impl Drop for Log {
    fn drop(&mut self) {
        unsafe { release(self as *mut _ as *mut u8, 77) }
    }
}

#[inline(never)]
pub(crate) fn child_peers(state: &Arc<RwLock<Status>>) -> Status {
    state.read().clone()
}

pub fn spawn_status_log(state: Arc<RwLock<Status>>, log: Arc<Mutex<Log>>) {
    base::spawn("child_peers_status", async move {
        let mut last: Option<Status> = None;
        loop {
            base::sleep_seconds(30.0).await;
            let status = child_peers(&state);
            if last.as_ref() == Some(&status) {
                continue;
            }
            log.lock().write(("child_peers status", &status));
            last = Some(status);
        }
    });
}

filler!(u0 33 u1 34 u2 35);
#[cfg(not(feature = "compare"))]
filler!(u3 36 u4 37 u5 38 u6 39 u7 40 u8 41 u9 42 u10 43 u11 44 u12 45 u13 46 u14 47 u15 48);

/// Another sleeping task in this module. With only one, the sleep is inlined into it.
pub fn spawn_naps() {
    base::spawn("naps", async {
        base::sleep_seconds(5.0).await;
        unsafe { opaque(black_box(&5u64) as *const _ as *const u8) }
        base::sleep_seconds(6.0).await;
    });
}

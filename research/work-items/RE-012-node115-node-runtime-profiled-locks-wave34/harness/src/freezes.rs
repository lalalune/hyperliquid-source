//! Profiled-lock writer whose operation applies a request and then reads the freeze status of the exchange record.
use crate::counted::Y;
use crate::lock::{Lock, Site, outside};
use chrono::{DateTime, Utc};
use std::{hint::black_box, sync::LazyLock};

/// Block context at the start of the exchange record. Only the fields the writer copies are named.
#[repr(C)]
pub struct Context {
    pub head: [u64; 3],
    pub x18: u64,
    pub x20: u64,
    pub height: u64,
    pub gap: [u64; 6],
    pub time: DateTime<Utc>,
}
impl Context {
    #[inline(always)]
    pub fn height(&self) -> u64 {
        self.height
    }
}
#[repr(C)]
pub struct Locus {
    pub context: Context,
}
/// Exchange record reached through the protected value (+0x450).
#[repr(C)]
pub struct Exchange {
    pub locus: Locus,
    pub opaque: [u8; 0x1c58 - 0x70],
    pub scheduled_freeze_height: Option<u64>,
    pub opaque2: [u8; 0x39d8 - 0x1c68],
    pub x39d8: u64,
}
const _: () = assert!(std::mem::offset_of!(Exchange, x39d8) == 0x39d8);
impl Exchange {
    pub fn at_freeze(&self) -> bool {
        if let Some(freeze_height) = self.scheduled_freeze_height {
            assert!(freeze_height >= self.locus.context.height());
            freeze_height == self.locus.context.height()
        } else {
            false
        }
    }
}
/// 0x470-byte protected value with the exchange record pointer at +0x450.
#[repr(C)]
pub struct Engine {
    pub opaque: [u64; 0x8a],
    pub record: &'static Exchange,
    pub tail: [u64; 3],
}

/// Opaque owned parts with out-of-line drops.
pub struct Act(pub [u64; 30]);
pub struct Fin(pub [u64; 15]);
pub struct Hist(pub [u64; 9]);
pub struct Ev(pub [u64; 3]);
impl Drop for Act {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}
impl Drop for Fin {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}
impl Drop for Hist {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}
impl Drop for Ev {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}

/// Request moved into the operation.
#[repr(C)]
pub struct Req {
    pub v: Vec<Vec<Y>>,
    pub t: u64,
}
#[repr(C)]
pub struct Item {
    pub a: Act,
    pub b: Fin,
}
/// 0xa8-byte result of the operation.
#[repr(C)]
pub struct Applied {
    pub items: Vec<Item>,
    pub events: Vec<Ev>,
    pub hist: Hist,
    pub extra: Option<(Vec<u8>, Vec<u8>)>,
}
/// Freeze status read from the exchange record.
pub struct Status {
    pub x18: u64,
    pub height: u64,
    pub time: DateTime<Utc>,
    pub x39d8: u64,
    pub frozen: bool,
}
/// 0x50-byte value the writer returns.
pub struct Outcome {
    pub events: Vec<Ev>,
    pub at: (bool, u64),
    pub status: Status,
}

/// Stand-in for the operation 0x56186c0 (its argument is passed by pointer).
#[inline(never)]
pub fn apply(args: (Req, &mut Engine)) -> Applied {
    let (r, g) = black_box(args);
    black_box(g);
    Applied { items: Vec::new(), events: Vec::new(), hist: Hist([r.t; 9]), extra: None }
}

#[inline(always)]
fn finish(req: Req, g: &mut Engine) -> Outcome {
    let events = {
        let a = apply((req, &mut *g));
        a.events
    };
    let height = g.record.locus.context.height();
    let freezing = match g.record.scheduled_freeze_height {
        Some(f) => {
            LazyLock::force(&crate::lock::REPORT);
            f == height
        }
        None => false,
    };
    Outcome {
        at: (freezing, height),
        status: Status {
            x18: g.record.locus.context.x18,
            height: g.record.locus.context.height(),
            time: g.record.locus.context.time,
            x39d8: g.record.x39d8,
            frozen: g.record.at_freeze(),
        },
        events,
    }
}

pub fn w_4fcb590(l: &Lock<Engine>, req: Req, site: &Site) -> Outcome {
    outside(move || l.compute_write_sampled(move |g| finish(req, g), site))
}
pub fn keep() {
    black_box(w_4fcb590 as *const ());
}

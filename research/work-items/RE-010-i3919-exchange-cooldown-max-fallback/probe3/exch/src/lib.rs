//! probe3 source shapes for #115 0x239afd0, BTreeMap ExtractIf::next (MIT).
//! None reproduces the target; see ../results.txt.
use chrono::{NaiveDateTime, TimeDelta};
use std::collections::BTreeMap;
use support::{deadline, hl_secs_to_duration, saturating_add};

pub struct S {
    pub m: BTreeMap<[u8; 20], NaiveDateTime>,
}
type Out = Vec<([u8; 20], NaiveDateTime)>;

fn nanos(secs: f64) -> TimeDelta {
    TimeDelta::nanoseconds(unsafe { hl_secs_to_duration(secs) }.as_nanos().min(i64::MAX as u128) as i64)
}
fn local_deadline(secs: f64, t: NaiveDateTime) -> NaiveDateTime {
    saturating_add(&t, nanos(secs))
}

/// MAX handled in this crate: the fallback folds into immediates.
#[unsafe(no_mangle)]
pub fn s_local(s: &mut S, secs: f64, now: NaiveDateTime) -> Out {
    let expired = |t: &NaiveDateTime| !(t.checked_add_signed(nanos(secs)).unwrap_or(NaiveDateTime::MAX) > now);
    s.m.extract_if(.., |_, t| expired(t)).collect()
}

/// Whole deadline in the helper crate.
#[unsafe(no_mangle)]
pub fn s_deadline(s: &mut S, secs: f64, now: NaiveDateTime) -> Out {
    let expired = |t: &NaiveDateTime| !(deadline(t, secs) > now);
    s.m.extract_if(.., |_, t| expired(t)).collect()
}

/// Only the saturating add in the helper crate, timestamp by reference.
#[unsafe(no_mangle)]
pub fn s_sat_ref(s: &mut S, secs: f64, now: NaiveDateTime) -> Out {
    let expired = |t: &NaiveDateTime| !(saturating_add(t, nanos(secs)) > now);
    s.m.extract_if(.., |_, t| expired(t)).collect()
}

/// Saturating add in the helper crate, timestamp copied first.
#[unsafe(no_mangle)]
pub fn s_sat_copy(s: &mut S, secs: f64, now: NaiveDateTime) -> Out {
    let expired = |t: &NaiveDateTime| {
        let t = *t;
        !(saturating_add(&t, nanos(secs)) > now)
    };
    s.m.extract_if(.., |_, t| expired(t)).collect()
}

/// Saturating add in the helper crate, timestamp passed by value to a local helper.
#[unsafe(no_mangle)]
pub fn s_sat_byval(s: &mut S, secs: f64, now: NaiveDateTime) -> Out {
    let expired = |t: &NaiveDateTime| !(local_deadline(secs, *t) > now);
    s.m.extract_if(.., |_, t| expired(t)).collect()
}

/// Single closure (no inner closure): different iterator-state layout.
#[unsafe(no_mangle)]
pub fn s_flat(s: &mut S, secs: f64, now: NaiveDateTime) -> Out {
    s.m.extract_if(.., |_, t| !(saturating_add(t, nanos(secs)) > now)).collect()
}

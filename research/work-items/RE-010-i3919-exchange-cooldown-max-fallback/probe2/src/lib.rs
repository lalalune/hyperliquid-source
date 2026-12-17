use chrono::{NaiveDateTime, TimeDelta};
use std::collections::BTreeMap;
use std::time::Duration;

pub struct S { pub m: BTreeMap<[u8; 20], NaiveDateTime> }

#[no_mangle]
pub fn prune_a(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
    s.m.extract_if(.., |_, t| {
        let d = Duration::from_secs_f64(secs);
        let n = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
        t.checked_add_signed(TimeDelta::nanoseconds(n)).unwrap_or(NaiveDateTime::MAX) <= now
    }).collect()
}

#[no_mangle]
pub fn prune_b(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
    let expired = |t: &NaiveDateTime| {
        let d = Duration::from_secs_f64(secs);
        let n = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
        t.checked_add_signed(TimeDelta::nanoseconds(n)).unwrap_or(NaiveDateTime::MAX) <= now
    };
    s.m.extract_if(.., |_, t| expired(t)).collect()
}

extern "Rust" { fn hl_secs_to_duration(x: f64) -> Duration; }

#[no_mangle]
pub fn prune_c(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
    let expired = |t: &NaiveDateTime| {
        let d = unsafe { hl_secs_to_duration(secs) };
        let n = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
        t.checked_add_signed(TimeDelta::nanoseconds(n)).unwrap_or(NaiveDateTime::MAX) <= now
    };
    s.m.extract_if(.., |_, t| expired(t)).collect()
}

#[no_mangle]
pub fn prune_d(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
    let expired = |t: NaiveDateTime| {
        let d = unsafe { hl_secs_to_duration(secs) };
        let n = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
        t.checked_add_signed(TimeDelta::nanoseconds(n)).unwrap_or(NaiveDateTime::MAX) <= now
    };
    s.m.extract_if(.., |_, t| expired(*t)).collect()
}

#[no_mangle]
pub fn prune_e(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
    let keep = |t: NaiveDateTime| {
        let d = unsafe { hl_secs_to_duration(secs) };
        let n = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
        t.checked_add_signed(TimeDelta::nanoseconds(n)).unwrap_or(NaiveDateTime::MAX) > now
    };
    s.m.extract_if(.., |_, t| !keep(*t)).collect()
}

pub mod helper {
    use super::*;
    pub fn keep_after(t: NaiveDateTime, secs: f64, now: &NaiveDateTime) -> bool {
        let d = unsafe { hl_secs_to_duration(secs) };
        let n = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
        t.checked_add_signed(TimeDelta::nanoseconds(n)).unwrap_or(NaiveDateTime::MAX) > *now
    }
}

pub mod user {
    use super::*;
    #[no_mangle]
    pub fn prune_f(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
        let keep = |t: NaiveDateTime| helper::keep_after(t, secs, &now);
        s.m.extract_if(.., |_, t| !keep(*t)).collect()
    }
}

pub mod consts {
    use super::*;
    pub static MAX_TIME: NaiveDateTime = NaiveDateTime::MAX;
}

pub mod user2 {
    use super::*;
    #[no_mangle]
    pub fn prune_g(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
        let keep = |t: NaiveDateTime| {
            let d = unsafe { hl_secs_to_duration(secs) };
            let n = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
            t.checked_add_signed(TimeDelta::nanoseconds(n)).unwrap_or(consts::MAX_TIME) > now
        };
        s.m.extract_if(.., |_, t| !keep(*t)).collect()
    }
    #[no_mangle]
    pub fn prune_h(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
        let keep = |t: NaiveDateTime| {
            let d = unsafe { hl_secs_to_duration(secs) };
            let n = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
            *t.checked_add_signed(TimeDelta::nanoseconds(n)).as_ref().unwrap_or(&consts::MAX_TIME) > now
        };
        s.m.extract_if(.., |_, t| !keep(*t)).collect()
    }
}

pub mod shapes {
    use super::*;
    #[inline(always)]
    fn dl(t: NaiveDateTime, secs: f64) -> Option<NaiveDateTime> {
        let d = unsafe { hl_secs_to_duration(secs) };
        let n = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
        t.checked_add_signed(TimeDelta::nanoseconds(n))
    }
    #[no_mangle]
    pub fn prune_i(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
        let keep = |t: NaiveDateTime| { let o = dl(t, secs); let r: &NaiveDateTime = match &o { Some(x) => x, None => &NaiveDateTime::MAX }; *r > now };
        s.m.extract_if(.., |_, t| !keep(*t)).collect()
    }
    #[no_mangle]
    pub fn prune_j(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
        let keep = |t: NaiveDateTime| { dl(t, secs).as_ref().map_or(&NaiveDateTime::MAX, |x| x) > &now };
        s.m.extract_if(.., |_, t| !keep(*t)).collect()
    }
    #[no_mangle]
    pub fn prune_k(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
        let keep = |t: NaiveDateTime| { std::cmp::max(dl(t, secs).unwrap_or(NaiveDateTime::MAX), now) != now };
        s.m.extract_if(.., |_, t| !keep(*t)).collect()
    }
    #[no_mangle]
    pub fn prune_l(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
        let keep = |t: NaiveDateTime| { now < dl(t, secs).unwrap_or(NaiveDateTime::MAX) };
        s.m.extract_if(.., |_, t| !keep(*t)).collect()
    }
    #[no_mangle]
    pub fn prune_m(s: &mut S, secs: f64, now: NaiveDateTime) -> Vec<([u8; 20], NaiveDateTime)> {
        let keep = |t: NaiveDateTime| { matches!(dl(t, secs).unwrap_or(NaiveDateTime::MAX).cmp(&now), std::cmp::Ordering::Greater) };
        s.m.extract_if(.., |_, t| !keep(*t)).collect()
    }
}

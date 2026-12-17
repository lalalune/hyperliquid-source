#![forbid(unsafe_code)]
#![allow(dead_code)]

use base_pop::Time;
use chrono::NaiveDateTime;
use std::collections::VecDeque;
use std::hint::black_box;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind6 {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
    E = 4,
    F = 5,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Elem80 {
    pub time: Time,
    pub payload: [u8; 60],
    pub tag: Kind6,
    pub pad: [u8; 7],
}

#[inline(never)]
pub fn pop_front_if_expired(dq: &mut VecDeque<Elem80>, secs: &f64, now: &Time) -> Option<Elem80> {
    let front = dq.front()?;
    let secs = *secs;
    if front.time + secs <= *now {
        dq.pop_front()
    } else {
        None
    }
}

fn main() {
    let mut dq: VecDeque<Elem80> = black_box(VecDeque::new());
    let now = black_box(Time(NaiveDateTime::MIN));
    let secs = black_box(60.0f64);
    let f: fn(&mut VecDeque<Elem80>, &f64, &Time) -> Option<Elem80> = black_box(pop_front_if_expired);
    black_box(f(&mut dq, &secs, &now));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(secs_since_epoch: i64) -> Elem80 {
        let dt = chrono::DateTime::from_timestamp(secs_since_epoch, 0)
            .expect("valid timestamp")
            .naive_utc();
        Elem80 {
            time: Time(dt),
            payload: [0u8; 60],
            tag: Kind6::A,
            pad: [0u8; 7],
        }
    }

    #[test]
    fn pop_front_if_expired_respects_delay_and_saturation() {
        let mut dq = VecDeque::new();
        let now = Time(chrono::DateTime::from_timestamp(1000, 0).unwrap().naive_utc());
        assert!(pop_front_if_expired(&mut dq, &60.0, &now).is_none());

        dq.push_back(mk(950));
        assert!(pop_front_if_expired(&mut dq, &60.0, &now).is_none());
        assert_eq!(dq.len(), 1);

        let popped = pop_front_if_expired(&mut dq, &50.0, &now);
        assert!(popped.is_some());
        assert!(dq.is_empty());

        dq.push_back(Elem80 {
            time: Time(NaiveDateTime::MAX),
            payload: [0u8; 60],
            tag: Kind6::F,
            pad: [0u8; 7],
        });
        assert!(pop_front_if_expired(&mut dq, &10.0, &now).is_none());
    }
}

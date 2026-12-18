//! RE-004, node #115. Dispatch boundary at 0x51fc3e0.
use node115_base::time::Sample;
use std::hint::black_box;

#[repr(C)]
pub struct Event {
    data: [u64; 124],
}

// Only the routing decisions and drop sites are in scope. Keep the
// callbacks opaque to allow unwinding without inventing error conditions.
impl Drop for Event {
    #[inline(never)]
    fn drop(&mut self) {
        #[cfg(not(test))]
        black_box((|_: &mut Event| {}) as fn(&mut Event))(self);
        #[cfg(test)]
        tests::record(tests::Step::Release(self.data[0]));
    }
}

#[repr(u64)]
pub enum Tag {
    First,
    Second,
    Timed,
    Off,
}

#[repr(C)]
pub struct State {
    tag: Tag,
    sink: [u64; 364],
    delay: bool,
}

#[inline(never)]
fn forward(s: &mut State, e: Event) {
    #[cfg(not(test))]
    black_box((s, e));
    #[cfg(test)]
    {
        tests::record(tests::Step::Own(e.data[0]));
        s.sink[0] = e.data[0];
    }
}

#[repr(C)]
struct Borrowed<'a> {
    time: Sample,
    event: &'a Event,
}

#[inline(never)]
fn send(s: &mut [u64; 364], t: &Sample, e: Borrowed<'_>) {
    #[cfg(not(test))]
    black_box((|_: &mut [u64; 364], _: &Sample, _: Borrowed<'_>| {}) as fn(_, _, _))(s, t, e);
    #[cfg(test)]
    {
        tests::record(tests::Step::Borrow(*t, e.time, e.event.data[0]));
        assert_eq!(s[0], 0, "simulated sink failure");
    }
}

fn stamp(n: Sample, delay: bool) -> Sample {
    if delay { n + 0.1 } else { n }
}

#[unsafe(no_mangle)]
pub fn route(s: &mut State, e: Event) {
    match s.tag {
        Tag::Timed => {
            #[cfg(not(test))]
            let t = stamp(Sample(chrono::Utc::now().naive_utc()), s.delay);
            #[cfg(test)]
            let t = stamp(tests::clock(), s.delay);
            send(&mut s.sink, &t, Borrowed { time: t, event: &e });
        }
        Tag::Off => {}
        _ => forward(s, e),
    }
}

fn main() {
    black_box(route as fn(&mut State, Event));
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDateTime;
    use std::{
        cell::RefCell,
        mem::{offset_of, size_of},
    };

    #[derive(Debug, PartialEq)]
    pub(super) enum Step {
        Clock,
        Borrow(Sample, Sample, u64),
        Own(u64),
        Release(u64),
    }
    use Step::*;
    thread_local! {
        static STEPS: RefCell<Vec<Step>> = const { RefCell::new(Vec::new()) };
    }
    pub(super) fn record(step: Step) {
        STEPS.with(|v| v.borrow_mut().push(step));
    }
    fn take() -> Vec<Step> {
        STEPS.with(|v| v.take())
    }
    fn sample(text: &str) -> Sample {
        Sample(text.parse().unwrap())
    }
    fn start() -> Sample {
        sample("2024-02-29T23:59:59.950000000")
    }
    pub(super) fn clock() -> Sample {
        record(Clock);
        start()
    }
    fn event() -> Event {
        Event { data: [123; 124] }
    }
    fn state(tag: Tag, delay: bool) -> State {
        State {
            tag,
            sink: [0; 364],
            delay,
        }
    }

    #[test]
    fn abi() {
        assert_eq!(size_of::<Tag>(), 8);
        assert_eq!(Tag::Timed as u64, 2);
        assert_eq!(Tag::Off as u64, 3);
        assert_eq!(size_of::<Event>(), 0x3e0);
        assert_eq!(size_of::<Sample>(), 12);
        assert_eq!(offset_of!(Borrowed, event), 16);
        assert_eq!(offset_of!(State, sink), 8);
        assert_eq!(offset_of!(State, delay), 0xb68);
    }
    #[test]
    fn timed_borrows_and_releases() {
        for delay in [false, true] {
            route(&mut state(Tag::Timed, delay), event());
            let t = if delay {
                sample("2024-03-01T00:00:00.050000000")
            } else {
                start()
            };
            assert_eq!(take(), [Clock, Borrow(t, t, 123), Release(123)]);
        }
    }
    #[test]
    fn upper_edge() {
        let max = Sample(NaiveDateTime::MAX);
        let before = Sample(max.0 - chrono::TimeDelta::milliseconds(100));
        assert_eq!(stamp(before, false), before);
        assert_eq!(stamp(before, true), max);
        assert_eq!(stamp(max, true), max);
    }
    #[test]
    fn no_clock_on_move_or_drop() {
        for delay in [false, true] {
            for tag in [Tag::First, Tag::Second] {
                let mut s = state(tag, delay);
                route(&mut s, event());
                assert_eq!(s.sink[0], 123);
                assert_eq!(take(), [Own(123), Release(123)]);
            }
            route(&mut state(Tag::Off, delay), event());
            assert_eq!(take(), [Release(123)]);
        }
    }
    #[test]
    fn cleanup_on_sink_unwind() {
        assert!(
            std::panic::catch_unwind(|| {
                let mut s = state(Tag::Timed, false);
                s.sink[0] = 1;
                route(&mut s, event());
            })
            .is_err()
        );
        assert_eq!(take(), [Clock, Borrow(start(), start(), 123), Release(123)]);
    }
}

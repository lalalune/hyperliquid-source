#![forbid(unsafe_code)]
//! Signal on a successful spot quantity removal, node #115 at 0x2d32af0.
//! Only signal is compared. Outlined functions model opaque calls that may unwind.
use std::hint::black_box;
type Address = [u8; 20];
// State and metadata are opaque. Array lengths here do not imply native sizes.
type State = [u64; 100];
#[repr(C)]
pub struct Context {
    pad: [u64; 12],
    time: [u32; 3],
    rest: [u32; 9],
    meta: [u64; 20],
}
#[repr(C, u64)]
enum Removed {
    Trigger([u64; 13]),
    Running([u64; 13]),
}
#[repr(align(16))]
struct Failure(#[allow(dead_code)] [u128; 7]);
// Space for the observed 112-byte error and its separate drop boundary.
impl Failure {
    #[inline(never)]
    fn dispose(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!()
        }
    }
}
impl Drop for Failure {
    fn drop(&mut self) {
        self.dispose()
    }
}
// The observed cleanup frees a positive signed capacity only.
pub enum Reason {
    Text(String),
    Empty,
    Cancel,
}
type View = [u64; 15];
#[repr(C)]
pub struct Detail {
    view: View,
    reason: Reason,
}
#[repr(C, u64)]
// Only tag 4 is constructed. Other constrains the stride in Vec::push.
pub enum Event {
    Signal {
        detail: Detail,
        key: u64,
        time: [u32; 3],
        user: Address,
    } = 4,
    Other([u64; 88]) = 9,
}
impl Drop for Event {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!()
        }
    }
}
#[cfg(not(test))]
#[inline(never)]
fn remove(s: &mut State, mut user: Address, key: u64) -> Result<Removed, Failure> {
    // Preserve the by-value copy, both routes and the unwind edge in the probe.
    black_box((s, key));
    black_box(&mut user);
    if black_box(false) {
        panic!()
    }
    if black_box(false) {
        Err(Failure([0; 7]))
    } else if black_box(false) {
        Ok(Removed::Trigger([0; 13]))
    } else {
        Ok(Removed::Running([0; 13]))
    }
}
#[cfg(not(test))]
#[inline(never)]
fn trigger(row: &[u64; 13], meta: &[u64; 20]) -> View {
    black_box((row, meta));
    if black_box(false) {
        panic!()
    }
    black_box([0; 15])
}
#[cfg(not(test))]
#[inline(never)]
fn running(row: &[u64; 13], meta: &[u64; 20]) -> View {
    black_box((row, meta));
    if black_box(false) {
        panic!()
    }
    black_box([1; 15])
}
#[inline(never)]
pub fn signal(
    state: &mut State,
    user: &Address,
    key: u64,
    reason: Reason,
    ctx: &Context,
    events: &mut Vec<Event>,
) {
    match remove(state, *user, key) {
        Err(e) => drop(e),
        Ok(row) => {
            let time = ctx.time;
            let view = match &row {
                Removed::Running(ref t) => running(t, &ctx.meta),
                Removed::Trigger(ref t) => trigger(t, &ctx.meta),
            };
            let detail = Detail { view, reason };
            events.push(Event::Signal {
                user: *user,
                time,
                detail,
                key,
            });
        }
    }
}
pub fn anchor() {
    black_box(signal as *const ());
}

#[cfg(test)]
fn remove(state: &mut State, user: Address, key: u64) -> Result<Removed, Failure> {
    assert_eq!(user, [7; 20]);
    let mut row = [0; 13];
    row[0] = key;
    match state[0] {
        0 => Ok(Removed::Trigger(row)),
        1 => Ok(Removed::Running(row)),
        _ => Err(Failure([0; 7])),
    }
}

#[cfg(test)]
fn trigger(row: &[u64; 13], meta: &[u64; 20]) -> View {
    let mut v = [meta[0]; 15];
    v[0] = row[0];
    v
}

#[cfg(test)]
fn running(row: &[u64; 13], meta: &[u64; 20]) -> View {
    let mut v = [meta[1]; 15];
    v[0] = row[0];
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<Event>(), 712);
        assert_eq!(size_of::<Detail>(), 144);
        assert_eq!(size_of::<Removed>(), 112);
        assert_eq!(size_of::<Result<Removed, Failure>>(), 128);
        assert_eq!(offset_of!(Context, time), 96);
        assert_eq!(offset_of!(Context, meta), 144);
    }

    #[test]
    fn signal_and_growth() {
        let mut context = Context {
            pad: [0; 12],
            time: [u32::MAX, 0, 5],
            rest: [0; 9],
            meta: [12; 20],
        };
        context.meta[1] = 23;
        let mut out = Vec::new();
        for i in 0..18 {
            let key = u64::MAX - i;
            signal(
                &mut [i % 2; 100],
                &[7; 20],
                key,
                Reason::Text(i.to_string()),
                &context,
                &mut out,
            );
            assert_eq!(out.len(), i as usize + 1);
            if i == 0 {
                assert_eq!(out.capacity(), 4)
            }
        }
        for (i, event) in out.iter().enumerate() {
            let Event::Signal {
                detail,
                key,
                time,
                user,
            } = event
            else {
                panic!()
            };
            assert_eq!(*time, context.time);
            assert_eq!(*user, [7; 20]);
            assert_eq!(*key, u64::MAX - i as u64);
            assert_eq!(detail.view[0], *key);
            assert_eq!(detail.view[1..], [context.meta[i % 2]; 14]);
            let Reason::Text(text) = &detail.reason else {
                panic!()
            };
            assert_eq!(*text, i.to_string());
        }
    }

    #[test]
    fn error_suppresses_signal() {
        let context = Context {
            pad: [0; 12],
            time: [0; 3],
            rest: [0; 9],
            meta: [0; 20],
        };
        let mut out = Vec::new();
        for reason in [
            Reason::Text("x".into()),
            Reason::Text(String::new()),
            Reason::Empty,
            Reason::Cancel,
        ] {
            signal(&mut [2; 100], &[7; 20], 0, reason, &context, &mut out);
            assert_eq!((out.len(), out.capacity()), (0, 0));
        }
    }
}

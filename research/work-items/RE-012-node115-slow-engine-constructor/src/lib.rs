//! Static #115 cleanup model. The large values and their fallible drops are opaque.
#![allow(dead_code)]
use std::{hint::black_box, sync::Arc};
#[repr(C, align(16))]
struct Registered([u64; 138]);
#[repr(u32, align(8))]
enum State {
    A([u64; 131]),
    B([u64; 130]),
}

#[inline(never)]
fn unregister(state: &mut Registered) {
    if black_box(state).0[0] == 1 {
        panic!()
    }
}
impl Drop for Registered {
    fn drop(&mut self) {
        unregister(self)
    }
}
struct Job([u64; 2137]);
impl Drop for Job {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(&mut *self).0[0] == 1 {
            panic!()
        }
    }
}
#[inline(never)]
fn release(job: Box<Job>) {
    drop(job)
}
#[repr(transparent)]
struct Owner(std::mem::ManuallyDrop<Box<Job>>);
impl Drop for Owner {
    fn drop(&mut self) {
        // SAFETY: Private, unique Box taken exactly once by the destructor.
        release(unsafe { std::mem::ManuallyDrop::take(&mut self.0) })
    }
}
#[cfg(not(feature = "plain"))]
type Seed = std::num::NonZeroU64;
#[cfg(feature = "plain")]
type Seed = u64;
struct Slow<T> {
    job: Owner,
    a: u8,
    shared: Arc<u64>,
    state: T,
    seed: Seed,
    count: u32,
    b: u8,
}
struct Pending {
    job: Owner,
    shared: Arc<u64>,
    state: std::mem::ManuallyDrop<Option<State>>,
    a: u8,
    b: u8,
}
#[cfg(not(test))]
extern "Rust" {
    fn register(s: &mut Option<State>) -> Registered;
}
#[inline(never)]
fn prepare(s: &mut Slow<Registered>) -> Option<(Buffer, Buffer)> {
    black_box(s);
    if black_box(false) {
        panic!()
    }
    black_box(None)
}
#[no_mangle]
fn construct(mut p: Pending) -> Slow<Registered> {
    let Pending {
        job, shared, a, b, ..
    } = p;
    let mut out = Slow {
        job,
        a,
        shared,
        // SAFETY: register consumes the state in place, including on unwind.
        state: unsafe { register(&mut p.state) },
        seed: Seed::try_from(0xf6401au64).unwrap(),
        count: 0,
        b,
    };
    let _ = prepare(&mut out);
    out
}
#[no_mangle]
fn keep() {
    black_box(std::ptr::drop_in_place::<Slow<Registered>> as *const ());
}
#[cfg(not(test))]
extern "C" {
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[repr(transparent)]
struct Buffer(std::mem::ManuallyDrop<Vec<u8>>);
#[cfg(not(test))]
impl Drop for Buffer {
    fn drop(&mut self) {
        let cap = self.0.capacity();
        // SAFETY: Only prepare may supply a buffer. Its contract requires
        // one jemalloc allocation of cap bytes for nonzero capacities.
        if cap != 0 {
            unsafe { sdallocx(self.0.as_mut_ptr(), cap, 0) }
        }
    }
}

#[cfg(test)]
unsafe fn register(s: &mut Option<State>) -> Registered {
    if s.take().is_some() {
        panic!("registration failed")
    }
    Registered([0; 138])
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of, ManuallyDrop};
    type Output = Slow<Registered>;
    #[test]
    fn transition() {
        assert_eq!(size_of::<Pending>(), 0x438);
        assert_eq!(size_of::<Output>(), 0x470);
        assert_eq!(size_of::<Job>(), 0x42c8);
        assert_eq!(size_of::<Option<(Buffer, Buffer)>>(), 48);
        assert_eq!(
            [
                offset_of!(Pending, state),
                offset_of!(Pending, job),
                offset_of!(Pending, shared),
                offset_of!(Pending, a),
                offset_of!(Pending, b)
            ],
            [0, 0x420, 0x428, 0x430, 0x431]
        );
        assert_eq!(
            [
                offset_of!(Output, state),
                offset_of!(Output, job),
                offset_of!(Output, shared),
                offset_of!(Output, seed),
                offset_of!(Output, count),
                offset_of!(Output, a),
                offset_of!(Output, b)
            ],
            [0, 0x450, 0x458, 0x460, 0x468, 0x46c, 0x46d]
        );
    }
    #[test]
    fn shared_lifetime() {
        for state in [None, Some(State::A([0; 131]))] {
            let shared = Arc::new(0);
            let weak = Arc::downgrade(&shared);
            let fail = state.is_some();
            let input = Pending {
                state: ManuallyDrop::new(state),
                job: Owner(ManuallyDrop::new(Box::new(Job([0; 2137])))),
                shared,
                a: 0,
                b: 1,
            };
            let result = std::panic::catch_unwind(|| construct(input));
            assert_eq!(result.is_err(), fail);
            if let Ok(output) = result {
                assert_eq!(weak.strong_count(), 1);
                assert_eq!(
                    (u64::from(output.seed), output.count, output.a, output.b),
                    (0xf6401a, 0, 0, 1)
                );
            }
            assert_eq!(weak.strong_count(), 0);
        }
    }
}

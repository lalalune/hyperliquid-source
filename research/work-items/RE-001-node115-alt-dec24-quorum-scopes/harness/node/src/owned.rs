//! Scopes whose closure owns values. `t_*` are compared; the closures they run are registered elsewhere or open.
//! An environment is dropped by the scope only when the lock tracker unwinds.
use crate::{l1_map::L1Map, stream_msg::Unit};
use base::lock_id::{LockId, Tracker};
use std::hint::black_box;

macro_rules! scope {
    ($n:literal, $id:expr, $run:expr, $allow:expr) => {
        Unit::tracked::<$n, _, _, _>($id, $run, $allow, || rayon_core::current_thread_index().is_some())
    };
}

#[inline(never)]
fn body<T, R: Default>(env: T) -> R {
    black_box(env);
    assert!(black_box(true));
    black_box(R::default())
}

/// 24-byte element with its cleanup out of line.
pub struct Batch(pub [u64; 3]);
impl Drop for Batch {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.0[0]) != 3);
    }
}
/// 64-byte snapshot returned by the read at 0x4fbcb40.
#[repr(C)]
pub struct Snapshot {
    pub first: Option<f64>,
    pub map: L1Map<[u8; 20], [u8; 20]>,
    pub last: f64,
    pub word: u64,
}
/// The shared payload is dropped before the text, although it lies behind it.
#[allow(dead_code)]
pub struct Job {
    pub shared: (u64, sampler::Payload),
    pub text: String,
}

#[inline(never)]
#[track_caller]
pub fn drive(id: &LockId, v: &[u64; 2], allow: bool) {
    let env = (black_box(Vec::<Batch>::new()), v, v, v);
    black_box(scope!(0x4f122c0, id, #[inline(never)] move || body::<_, [u64; 16]>(env), allow));
    let env = (black_box(Vec::<Batch>::new()), v, v, v);
    black_box(scope!(0x4f152a0, id, #[inline(never)] move || body::<_, [u64; 15]>(env), allow));
    let env = (black_box(None::<Job>), v, v);
    scope!(0x4f18bd0, id, #[inline(never)] move || body::<_, ()>(env), allow);
    let state = black_box(Snapshot { first: None, map: L1Map::new(), last: 0.0, word: 0 });
    scope!(0x4f23720, id, #[inline(never)] move || body::<_, ()>((state, v)), allow);
}

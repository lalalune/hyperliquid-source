//! Model of the 300-second history recorders 0x54df000 / 0x54df490.
use std::collections::VecDeque;
use std::hint::black_box;

use node115_base::time::Sample;
use hl_i3908_p02n_l1::{after, push_hist, Hist, Snap};

#[repr(u16)]
#[derive(Debug)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn std::any::Any + Send>) = 3,
    NoContext = 0x156,
    Last = 0x1a1,
}

#[repr(C)]
pub struct Ctx {
    pub pad: [u64; 41],
    pub snaps: Vec<Snap>,
}

#[repr(C)]
pub struct State<A> {
    pub pad0: [u64; 12],
    pub time: Sample,
    pub pad1: [u32; 1],
    pub aux: A,
    pub ctxs: Vec<Ctx>,
    pub pad2: [u64; 1716],
    pub history: VecDeque<Hist>,
}

pub struct A1(pub [u64; 234]);
pub struct A2(pub [u64; 234 + 366]);

impl<A> State<A> {
    /// Boundary for 0x54d57b0.
    #[inline(never)]
    fn check(&mut self, flag: bool, key: u64, n: u32) -> Result<Vec<String>, L1Err> {
        if black_box((self as *mut Self, flag, key, n)).1 { panic!("check") }
        black_box(Ok(Vec::new()))
    }

    #[inline(never)]
    pub fn check_other(&mut self, key: u64) -> bool {
        self.check(true, key, 1).is_ok()
    }

    #[inline(never)]
    pub fn record(&mut self, key: u64, n: u32) -> Result<Vec<String>, L1Err> {
        let names = self.check(false, key, n)?;
        let now = self.time;
        let ctx = crate::clearinghouses::first(&self.ctxs);
        push_hist(&mut self.history, Hist { time: now, snaps: ctx.snaps.clone() });
        while self.history.len() > 100 && self.history.front().is_some_and(|h| after(h.time, 300) < now) {
            self.history.pop_front();
        }
        Ok(names)
    }
}

const _: () = {
    assert!(core::mem::offset_of!(State<A1>, time) == 0x60);
    assert!(core::mem::offset_of!(State<A1>, ctxs) == 0x7c0);
    assert!(core::mem::offset_of!(State<A1>, history) == 0x3d78);
    assert!(core::mem::offset_of!(State<A2>, ctxs) == 0x7c0 + 0xb70);
    assert!(core::mem::offset_of!(Ctx, snaps) == 0x148);
    assert!(core::mem::size_of::<L1Err>() == 0x70);
};

#[inline(never)]
pub fn anchor() {
    black_box(State::<A1>::record as fn(&mut State<A1>, u64, u32) -> Result<Vec<String>, L1Err>);
    black_box(State::<A2>::record as fn(&mut State<A2>, u64, u32) -> Result<Vec<String>, L1Err>);
    black_box(State::<A1>::check_other as fn(&mut State<A1>, u64) -> bool);
    black_box(State::<A2>::check_other as fn(&mut State<A2>, u64) -> bool);
}

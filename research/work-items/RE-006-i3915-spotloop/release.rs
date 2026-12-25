//! RE-006 #3915. Ownership model of the intermediate spot match.
//! The two independent row vectors per side use the MIT release layout
//! from RE-006-i3915-book-event-release. Only drop-relevant fields named.
#![allow(dead_code)]
#[cfg(not(test))]
#[path = "../RE-010-i3919-exchange-l1map-try-collect-outlined/probe/base/src/lib.rs"]
mod allocator;

use std::mem::ManuallyDrop;

type Rows = Vec<[u64; 4]>;
#[repr(u64)]
enum Flag {
    First,
    Second,
}
#[repr(C)]
struct Detail(Flag, [u64; 4], Option<Rows>);
#[repr(C)]
struct Participant(
    ManuallyDrop<Option<Detail>>,
    [u64; 9],
    ManuallyDrop<Option<Rows>>,
    [u64; 17],
);
impl Drop for Participant {
    #[inline(always)]
    fn drop(&mut self) {
        // Both fields own independent optional vectors of trivially
        // droppable rows. Neither drop can unwind.
        unsafe {
            ManuallyDrop::drop(&mut self.2);
            ManuallyDrop::drop(&mut self.0);
        }
    }
}
#[repr(C)]
pub struct Fill(Flag, [u64; 6], Participant, Participant);
const _: () = {
    assert!(size_of::<Fill>() == 648);
    assert!(size_of::<Participant>() == 296);
    assert!(std::mem::offset_of!(Fill, 2) == 56);
};
pub enum Rejection {
    V0(u64),
    V1(u64),
    Text(String, u64),
    V3(u64),
    V4(u64),
    V5(u64),
    Cross(u64, u64),
    V7(u64),
    V8(u64),
    V9(u64),
    V10(u64),
    V11(u64),
    V12(u64),
    V13(u64),
    V14(u64),
    V15(u64),
    V16(u64),
    V17(u64),
    V18(u64),
    V19(u64),
    V20(u64),
    V21(u64),
    V22(u64),
    V23(u64),
    V24(u64),
    V25(u64),
    V26(u64),
}

pub struct Step {
    error: Option<Rejection>,
    fill: Option<Fill>,
    lots: u64,
    maker: u8,
}
#[unsafe(no_mangle)]
pub fn step_drop() -> unsafe fn(*mut Step) {
    std::ptr::drop_in_place::<Step>
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Step, fill) == 0);
    assert!(offset_of!(Step, error) == 648);
    assert!(offset_of!(Participant, 2) == 136);
    assert!(offset_of!(Detail, 2) == 40);
    assert!(size_of::<Option<Rejection>>() == 32);
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;
    fn rows(code: usize) -> Option<Rows> {
        match code {
            0 => None,
            1 => Some(Vec::new()),
            k => Some(vec![[11; 4]; k - 1]),
        }
    }
    fn side(a: usize, b: usize) -> Participant {
        let detail = (a != 0).then(|| Detail(Flag::First, [0; 4], rows(a - 1)));
        Participant(
            ManuallyDrop::new(detail),
            [0; 9],
            ManuallyDrop::new(rows(b)),
            [0; 17],
        )
    }
    #[test]
    fn combinations() {
        for k in 0..=144 {
            for e in [
                None,
                Some(Rejection::V0(0)),
                Some(Rejection::Text(String::new(), 0)),
                Some(Rejection::Text("USDC".into(), 0)),
            ] {
                let f = (k < 144).then(|| {
                    Fill(
                        Flag::Second,
                        [0; 6],
                        side(k % 4, k / 4 % 3),
                        side(k / 12 % 4, k / 48 % 3),
                    )
                });
                let mut value = MaybeUninit::new(Step {
                    error: e,
                    fill: f,
                    lots: 0,
                    maker: 0,
                });
                // Fully initialized Rust values, dropped exactly once.
                unsafe { step_drop()(value.as_mut_ptr()) }
            }
        }
    }
}

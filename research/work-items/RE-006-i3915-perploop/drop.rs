//! RE-006, Linux #115. Independent ownership and layout reconstruction.
//! The normal Step and Sweep drops are also exercised as standalone Rust
//! with the system allocator. The static comparison links sized_free against
//! the #115 allocator ABI in an offline interpreter.
#![allow(dead_code)]
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAllocator;
    extern "C" {
        fn sized_free(addr: *mut u8, n: usize, flags: i32);
        fn aligned_alloc_with_flags(n: usize, flags: i32) -> *mut u8;
    }
    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        }
    }
    unsafe impl GlobalAlloc for SizedAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            aligned_alloc_with_flags(layout.size(), flags(layout))
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            sized_free(p, layout.size(), flags(layout))
        }
    }
    #[global_allocator]
    static ALLOC: SizedAllocator = SizedAllocator;
}
#[cfg(not(step_only))]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::{
    mem::{ManuallyDrop, MaybeUninit},
    ptr,
};

// Presence at +0 and the secondary arm at +0x30 use u32 discriminants.
// Only arms 0 and 1 own values. The two vectors own 32-byte builder rows.
type Builder = Option<Vec<[u64; 4]>>;
#[repr(u32)]
enum Presence {
    No,
    Yes,
}
#[repr(C)]
struct Legacy {
    tag: Presence,
    before: [u64; 4],
    builders: Builder,
    after: [u64; 4],
}
#[repr(C)]
struct TradeSide {
    tag: Presence,
    prefix: [u64; 5],
    secondary: MaybeUninit<Legacy>,
    middle: [u64; 5],
    first: ManuallyDrop<Builder>,
    suffix: [u64; 10],
}
impl Drop for TradeSide {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.first);
            let slot = self.secondary.as_mut_ptr();
            if slot.cast::<u32>().read() != 2 {
                ptr::drop_in_place(slot);
            }
        }
    }
}
#[repr(C)]
struct Fill {
    bid: TradeSide,
    ask: TradeSide,
    amounts: [u64; 7],
}
// RE-002-node115-p08-order-row-box-drop identified the string arm's
// position. Index 2 with 26 other variants places the absent marker at
// MIN+27. Only the string arm owns an allocation. Unidentified reasons
// stay numbered. The payload of that arm beyond String is undetermined.
enum Error {
    Tick,
    Minimum(f64),
    Message(String, u64),
    E3,
    E4,
    ReduceOnly,
    PostOnly(f64, f64),
    E7,
    Ioc,
    E9,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    E16,
    E17,
    E18,
    Band,
    E20,
    E21,
    E22,
    Halt,
    OpenLimit,
    Priority,
    PriorityReduce,
}
#[repr(C)]
pub struct Step {
    fill: MaybeUninit<Fill>,
    error: ManuallyDrop<Option<Error>>,
    limit: u64,
    status: u8,
}
impl Drop for Step {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.error);
            let trade = self.fill.as_mut_ptr();
            if trade.cast::<u32>().read() != 2 {
                ptr::drop_in_place(trade);
            }
        }
    }
}
const _: () = assert!(size_of::<Step>() == 0x2a8);
const _: () = assert!(size_of::<Fill>() == 0x278);
const _: () = assert!(core::mem::offset_of!(TradeSide, first) == 0xb8);
const _: () = assert!(core::mem::offset_of!(TradeSide, secondary) == 0x30);
const _: () = assert!(core::mem::offset_of!(Legacy, builders) == 0x28);
const _: () = assert!(core::mem::offset_of!(Step, error) == 0x278);
const _: () = assert!(core::mem::offset_of!(Step, limit) == 0x298);
const _: () = assert!(core::mem::offset_of!(Step, status) == 0x2a0);
#[cfg(step_only)]
#[no_mangle]
pub unsafe fn drop_step(row: *mut Step) {
    ptr::drop_in_place(row);
}

#[cfg(not(step_only))]
#[no_mangle]
pub static DROP_STEP: unsafe fn(*mut Step) = ptr::drop_in_place::<Step>;

#[cfg(not(step_only))]
type User = [u8; 20];
#[cfg(not(step_only))]
type AddressSet = BTreeSet<User>;
// Keeping the owning iterator's destructor visible as a separate item
// changes the ThinLTO inlining of BTreeSet in the enclosing Sweep drop.
#[cfg(not(step_only))]
#[no_mangle]
pub static DROP_ITER: unsafe fn(*mut <AddressSet as IntoIterator>::IntoIter) = ptr::drop_in_place;
#[cfg(not(step_only))]
#[repr(C)]
struct Deferred(User, Vec<u64>);
#[cfg(not(step_only))]
enum Pending {
    Queue(VecDeque<Deferred>),
    Tree(BTreeMap<User, Vec<u64>>),
}
// Declaration order determines which owners unwind first. Rust chooses
// the physical offsets independently, checked below on this compiler.
#[cfg(not(step_only))]
pub struct Sweep {
    amounts: [u64; 2],
    flipped: AddressSet,
    affected: Option<AddressSet>,
    closed: Vec<[u64; 4]>,
    fills: Vec<Fill>,
    cancels: Vec<[u64; 5]>,
    pending: Pending,

    rests: bool,
}
#[cfg(not(step_only))]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<Deferred>() == 48 && offset_of!(Deferred, 1) == 24);
    assert!(size_of::<Sweep>() == 0xb8 && offset_of!(Sweep, flipped) == 0x98);
    assert!(offset_of!(Sweep, affected) == 0 && offset_of!(Sweep, pending) == 0x68);
    assert!(offset_of!(Sweep, closed) == 0x20 && offset_of!(Sweep, fills) == 0x38);
    assert!(offset_of!(Sweep, cancels) == 0x50 && offset_of!(Sweep, amounts) == 0x88);
};
#[cfg(not(step_only))]
#[no_mangle]
pub static DROP_SWEEP: unsafe fn(*mut Sweep) = ptr::drop_in_place::<Sweep>;

#[cfg(all(test, not(step_only)))]
mod tests {
    use super::*;
    fn side(n: usize) -> TradeSide {
        let mut secondary = MaybeUninit::<Legacy>::uninit();
        if n == 0 {
            // The discriminator is the only initialized word in this arm.
            unsafe { secondary.as_mut_ptr().cast::<u32>().write(2) }
        } else {
            secondary.write(Legacy {
                tag: Presence::No,
                before: [0; 4],
                builders: Some(vec![[0; 4]; n]),
                after: [0; 4],
            });
        }
        TradeSide {
            tag: Presence::Yes,
            prefix: [0; 5],
            secondary,
            middle: [0; 5],
            first: ManuallyDrop::new(Some(vec![[1; 4]; n])),
            suffix: [0; 10],
        }
    }
    fn fill(n: usize) -> Fill {
        Fill {
            bid: side(n),
            ask: side(n + 1),
            amounts: [0; 7],
        }
    }
    #[test]
    fn quote_arms() {
        for error in [
            None,
            Some(Error::ReduceOnly),
            Some(Error::Message(String::from("fixture"), 0)),
        ] {
            let step = Step {
                fill: MaybeUninit::new(fill(3)),
                error: ManuallyDrop::new(error),
                limit: 11,
                status: 3,
            };
            if step.error.is_none() {
                let word = unsafe { ptr::addr_of!(step.error).cast::<u64>().read() };
                assert_eq!(word, (1u64 << 63) + 27);
            }
            let mut step = ManuallyDrop::new(step);
            unsafe { DROP_STEP(&mut *step) }
        }
        let mut absent = MaybeUninit::<Fill>::uninit();
        unsafe { absent.as_mut_ptr().cast::<u32>().write(2) }
        drop(Step {
            fill: absent,
            error: ManuallyDrop::new(None),
            limit: 0,
            status: 0,
        });
    }
    #[test]
    fn sweep_arms() {
        for n in [0u8, 1, 25] {
            for tree in [true, false] {
                let entries = (0..n).map(|i| ([i; 20], vec![i as u64]));
                let pending = if tree {
                    Pending::Tree(entries.collect())
                } else {
                    Pending::Queue(entries.map(|(u, v)| Deferred(u, v)).collect())
                };
                let set = || -> AddressSet { (0..n).map(|i| [i; 20]).collect() };
                let mut s = ManuallyDrop::new(Sweep {
                    amounts: [0; 2],
                    flipped: set(),
                    affected: Some(set()),
                    closed: vec![[0; 4]; n as usize],
                    fills: vec![fill(1), fill(0)],
                    cancels: vec![[0; 5]; n as usize],
                    pending,
                    rests: false,
                });
                unsafe { DROP_SWEEP(&mut *s) }
            }
        }
    }
}

// MIT. Layout stand-ins adapted from RE-010-i3919-exchange-event-append.
use std::collections::BTreeSet;

#[repr(C)]
pub struct Creation(String, u64, String, u64, String, String, [u64; 5]);
#[repr(C)]
pub struct Registration(String, String, u64, BTreeSet<u64>, BTreeSet<u64>);
pub enum Update {
    Create(ManuallyDrop<Creation>),
    Change(u64),
    Register(ManuallyDrop<Registration>, u64),
    Other(u64),
}
#[repr(u64)]
pub enum Envelope {
    Large([u64; 88]) = 0,
    Outcome(Update) = 7,
}
const _: () = assert!(size_of::<Update>() == 152 && size_of::<Envelope>() == 712);

#[inline(never)]
fn publish<I: Iterator<Item = Envelope>>(out: &mut Vec<Envelope>, events: I) {
    out.extend(events)
}

#[unsafe(no_mangle)]
pub fn single(out: &mut Vec<Envelope>, input: std::array::IntoIter<Update, 1>) {
    publish(out, input.map(Envelope::Outcome))
}
#[unsafe(no_mangle)]
pub fn pair(out: &mut Vec<Envelope>, first: Option<Update>, second: Option<Update>) {
    publish(out, first.into_iter().chain(second).map(Envelope::Outcome))
}
use std::mem::ManuallyDrop;
impl Drop for Update {
    #[inline(always)]
    fn drop(&mut self) {
        // Each owned variant drops its sole manually managed field exactly once.
        unsafe {
            match self {
                Self::Create(x) => ManuallyDrop::drop(x),
                Self::Register(x, _) => ManuallyDrop::drop(x),
                _ => (),
            }
        }
    }
}
#[unsafe(no_mangle)]
pub fn reserve(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}

use std::mem::MaybeUninit;
#[repr(C)]
// Private invariant: 0 <= start <= end <= 1. Only the live range owns a value.
pub struct Pending {
    start: usize,
    end: usize,
    slot: MaybeUninit<Update>,
}
#[inline(never)]
unsafe fn release(slot: &mut MaybeUninit<Update>, start: usize, end: usize) {
    unsafe {
        std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(
            slot.as_mut_ptr().add(start),
            end - start,
        ));
    }
}
impl Drop for Pending {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { release(&mut self.slot, self.start, self.end) }
    }
}
#[unsafe(no_mangle)]
pub fn append(out: &mut Vec<Envelope>, input: Pending) {
    out.reserve(input.end.wrapping_sub(input.start));
    let dst = out.as_mut_ptr();
    let mut len = out.len();
    // Reserve guarantees one spare slot for a live item. No panicking operation
    // intervenes between the move and advancing the cursor. Commit length last.
    let mut item = input;
    if item.start != item.end {
        unsafe {
            dst.add(len)
                .write(Envelope::Outcome(item.slot.assume_init_read()));
        }
        len = len.wrapping_add(1);
        item.start = 1;
    }
    unsafe {
        out.set_len(len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(out: &[Envelope], expected: &[u64]) {
        assert_eq!(out.len(), expected.len());
        for (row, &id) in out.iter().zip(expected) {
            assert_eq!(unsafe { (row as *const Envelope).cast::<u64>().read() }, 7);
            assert!(matches!(row, Envelope::Outcome(Update::Change(n)) if *n == id));
        }
    }

    #[test]
    fn singleton_cursor() {
        for (start, end) in [(0, 0), (0, 1), (1, 1)] {
            let mut out = vec![Envelope::Outcome(Update::Change(9))];
            let slot = if start == end {
                MaybeUninit::uninit()
            } else {
                MaybeUninit::new(Update::Change(17))
            };
            append(&mut out, Pending { start, end, slot });
            check(&out, if start == end { &[9] } else { &[9, 17] });
        }
    }

    #[test]
    fn optional_order() {
        for capacity in [0, 2] {
            for (a, b, ids) in [
                (None, None, &[][..]),
                (Some(3), None, &[3]),
                (None, Some(5), &[5]),
                (Some(3), Some(5), &[3, 5]),
            ] {
                let mut out = Vec::with_capacity(capacity);
                pair(&mut out, a.map(Update::Change), b.map(Update::Change));
                check(&out, ids);
            }
        }
    }
}

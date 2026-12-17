// Independent native ownership experiment for #115. MIT.
use std::alloc::{GlobalAlloc, Layout};
use std::mem::ManuallyDrop;
use std::sync::atomic::{AtomicUsize, Ordering};
struct Alloc;
extern "C" {
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        #[cfg(test)]
        {
            std::alloc::System.alloc(layout)
        }
        #[cfg(not(test))]
        {
            let _ = layout;
            std::ptr::null_mut()
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        {
            #[cfg(not(test))]
            {
                _rjem_sdallocx(p, l.size(), 0)
            }
            #[cfg(test)]
            {
                fixture::freed(p);
                std::alloc::System.dealloc(p, l);
            }
        }
    }
}
#[global_allocator]
static ALLOC: Alloc = Alloc;
#[cfg(not(test))]
extern "Rust" {
    fn zero(x: &mut &AtomicUsize);
    fn other(x: &mut &AtomicUsize);
    fn timer(x: &mut Timer);
}
#[repr(transparent)]
pub struct Owner<'a, const K: u8>(&'a AtomicUsize);
impl<const K: u8> Drop for Owner<'_, K> {
    fn drop(&mut self) {
        if self.0.fetch_sub(1, Ordering::Release) == 1 {
            std::sync::atomic::fence(Ordering::Acquire);
            unsafe {
                if K == 0 {
                    zero(&mut self.0)
                } else {
                    other(&mut self.0)
                }
            }
        }
    }
}
#[repr(u8)]
pub enum Driver<'a> {
    A(Owner<'a, 0>),
    B(Owner<'a, 1>),
}
#[repr(C)]
pub struct Timer([u64; 12]);
#[inline(never)]
fn release_timer(t: &mut Timer) {
    unsafe { timer(t) }
}
impl Drop for Timer {
    fn drop(&mut self) {
        release_timer(self)
    }
}
#[repr(C)]
struct Deadline<'a> {
    driver: Driver<'a>,
    timer: Timer,
}
struct Clear<'a>(&'a mut u8);
impl Drop for Clear<'_> {
    fn drop(&mut self) {
        *self.0 = 0;
    }
}
#[repr(C)]
pub struct Read<'a> {
    deadline: ManuallyDrop<Deadline<'a>>,
    gap: [u8; 289],
    owned: u8,
    timer_tag: u8,
    reserved: [u8; 5],
    read_tag: u8,
}
impl Drop for Read<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        if self.read_tag == 3 && self.timer_tag == 3 {
            let _clear = Clear(&mut self.owned);
            unsafe { ManuallyDrop::drop(&mut self.deadline) }
        }
    }
}
#[repr(C)]
pub struct Send<'a> {
    prefix: [u8; 104],
    second: ManuallyDrop<Option<Vec<u8>>>,
    first: ManuallyDrop<Vec<u8>>,
    gap: [u8; 208],
    read: ManuallyDrop<Read<'a>>,
    reserved: u8,
    middle_tag: u8,
    tail: [u8; 6],
    outer_tag: u8,
}
struct Guard<T>(*mut ManuallyDrop<T>);
impl<T> Drop for Guard<T> {
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut *self.0) }
    }
}
#[no_mangle]
pub unsafe fn send_native(p: *mut Send<'_>) {
    if (*p).outer_tag == 3 && (*p).middle_tag == 3 {
        let second_guard = Guard(std::ptr::addr_of_mut!((*p).second));
        let first_guard = Guard(std::ptr::addr_of_mut!((*p).first));
        ManuallyDrop::drop(&mut (*p).read);
        std::mem::forget(first_guard);
        std::mem::forget(second_guard);
        ManuallyDrop::drop(&mut (*p).first);
        let second = std::ptr::addr_of_mut!((*p).second);
        if second.cast::<usize>().read() != (1usize << 63) {
            std::ptr::drop_in_place(second.cast::<Vec<u8>>());
        }
    }
}

#[cfg(test)]
use fixture::{other, timer, zero};
#[cfg(test)]
mod fixture {
    use super::*;
    use std::sync::atomic::AtomicU64;
    static FIRST: AtomicUsize = AtomicUsize::new(0);
    static SECOND: AtomicUsize = AtomicUsize::new(0);
    static TRACE: AtomicU64 = AtomicU64::new(0);
    static FAULT: AtomicUsize = AtomicUsize::new(0);
    fn record(value: u64) {
        TRACE
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |x| {
                Some(x * 10 + value)
            })
            .unwrap();
    }
    pub(super) fn freed(p: *mut u8) {
        if p as usize == FIRST.load(Ordering::Relaxed) {
            record(4);
        }
        if p as usize == SECOND.load(Ordering::Relaxed) {
            record(5);
        }
    }
    pub(super) unsafe fn zero(_: &mut &AtomicUsize) {
        record(1);
        if FAULT.load(Ordering::Relaxed) == 1 {
            panic!("driver");
        }
    }
    pub(super) unsafe fn other(_: &mut &AtomicUsize) {
        record(2);
        if FAULT.load(Ordering::Relaxed) == 1 {
            panic!("driver");
        }
    }
    pub(super) unsafe fn timer(_: &mut Timer) {
        record(3);
        if FAULT.load(Ordering::Relaxed) == 2 {
            panic!("timer");
        }
    }
    #[test]
    fn native_layout_and_unwind() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Send, second), 0x68);
        assert_eq!(offset_of!(Send, first), 0x80);
        assert_eq!(offset_of!(Send, read), 0x168);
        assert_eq!(offset_of!(Send, middle_tag), 0x309);
        assert_eq!(offset_of!(Send, outer_tag), 0x310);
        assert_eq!(offset_of!(Read, owned) + 0x168, 0x2f9);
        assert_eq!(offset_of!(Read, timer_tag) + 0x168, 0x2fa);
        assert_eq!(offset_of!(Read, read_tag) + 0x168, 0x300);
        assert_eq!(size_of::<Deadline>(), 112);
        std::panic::set_hook(Box::new(|_| {}));
        let mut cases = 0;
        for gates in 0..16 {
            for variant in 0..2 {
                for count in [0, 1, 2, usize::MAX] {
                    for cap in [0, 1, 7] {
                        for second_kind in 0..3 {
                            for fault in 0..3 {
                                let refs = AtomicUsize::new(count);
                                let first = Vec::<u8>::with_capacity(cap);
                                let second = match second_kind {
                                    0 => None,
                                    1 => Some(Vec::new()),
                                    _ => Some(Vec::<u8>::with_capacity(9)),
                                };
                                FIRST.store(
                                    if cap == 0 { 0 } else { first.as_ptr() as usize },
                                    Ordering::Relaxed,
                                );
                                SECOND.store(
                                    if second_kind == 2 {
                                        second.as_ref().unwrap().as_ptr() as usize
                                    } else {
                                        0
                                    },
                                    Ordering::Relaxed,
                                );
                                TRACE.store(0, Ordering::Relaxed);
                                FAULT.store(fault, Ordering::Relaxed);
                                let mut state = Send {
                                    prefix: [0; 104],
                                    second: ManuallyDrop::new(second),
                                    first: ManuallyDrop::new(first),
                                    gap: [0; 208],
                                    read: ManuallyDrop::new(Read {
                                        deadline: ManuallyDrop::new(Deadline {
                                            driver: if variant == 0 {
                                                Driver::A(Owner(&refs))
                                            } else {
                                                Driver::B(Owner(&refs))
                                            },
                                            timer: Timer([0; 12]),
                                        }),
                                        gap: [0; 289],
                                        owned: 171,
                                        timer_tag: if gates & 1 != 0 { 3 } else { 2 },
                                        reserved: [0; 5],
                                        read_tag: if gates & 2 != 0 { 3 } else { 2 },
                                    }),
                                    reserved: 0,
                                    middle_tag: if gates & 4 != 0 { 3 } else { 2 },
                                    tail: [0; 6],
                                    outer_tag: if gates & 8 != 0 { 3 } else { 2 },
                                };
                                let outer = gates & 12 == 12;
                                let active = gates == 15;
                                let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                    || unsafe { send_native(&mut state) },
                                ))
                                .is_err();
                                assert_eq!(
                                    panic,
                                    active && (fault == 2 || (fault == 1 && count == 1))
                                );
                                assert_eq!(
                                    refs.load(Ordering::Relaxed),
                                    count.wrapping_sub(usize::from(active))
                                );
                                assert_eq!(state.read.owned, if active { 0 } else { 171 });
                                let mut expected = 0;
                                if active {
                                    if count == 1 {
                                        expected = variant + 1;
                                    }
                                    expected = expected * 10 + 3;
                                }
                                if outer {
                                    if cap != 0 {
                                        expected = expected * 10 + 4;
                                    }
                                    if second_kind == 2 {
                                        expected = expected * 10 + 5;
                                    }
                                }
                                assert_eq!(TRACE.load(Ordering::Relaxed), expected);
                                FIRST.store(0, Ordering::Relaxed);
                                SECOND.store(0, Ordering::Relaxed);
                                if !outer {
                                    unsafe {
                                        ManuallyDrop::drop(&mut state.first);
                                        ManuallyDrop::drop(&mut state.second);
                                    }
                                }
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 3456);
        println!("native layout and {cases} normal/single-unwind cases passed");
    }
}

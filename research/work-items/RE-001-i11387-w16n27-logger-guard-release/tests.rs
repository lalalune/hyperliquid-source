// SPDX-License-Identifier: MIT
#[path = "candidate.rs"]
mod candidate;
use candidate::{Guard, release_guard};
use std::sync::atomic::{AtomicUsize, Ordering};
static SLOW: AtomicUsize = AtomicUsize::new(0);
#[unsafe(no_mangle)]
fn release_slow(guard: &mut Guard) {
    assert!(guard.debt.is_none());
    assert_eq!(unsafe { &*guard.allocation }.load(Ordering::Relaxed), 0);
    SLOW.fetch_add(1, Ordering::Relaxed);
}
#[test]
fn debt_and_reference_boundaries() {
    let mut cases = 0;
    for count in [1, 2, 3, usize::MAX] {
        for mode in 0..6 {
            let allocation = [AtomicUsize::new(count), AtomicUsize::new(99), AtomicUsize::new(88)];
            let data = allocation.as_ptr().wrapping_byte_add(16) as usize;
            let original = match mode { 0 => 0, 1 => data, 2 => 3, 3 => 0, 4 => usize::MAX, _ => data + 8 };
            let debt = AtomicUsize::new(original);
            let mut guard = Guard { allocation: allocation.as_ptr(), debt: if mode == 0 { None } else { Some(&debt) } };
            let before = SLOW.load(Ordering::Relaxed);
            unsafe { release_guard(&mut guard) };
            assert!(guard.debt.is_none());
            let paid = mode == 1;
            assert_eq!(allocation[0].load(Ordering::Relaxed), if paid { count } else { count - 1 });
            assert_eq!(debt.load(Ordering::Relaxed), if paid { 3 } else { original });
            assert_eq!(SLOW.load(Ordering::Relaxed) - before, usize::from(!paid && count == 1));
            assert_eq!(allocation[1].load(Ordering::Relaxed), 99);
            assert_eq!(allocation[2].load(Ordering::Relaxed), 88);
            cases += 1;
        }
    }
    assert_eq!(cases, 24);
}

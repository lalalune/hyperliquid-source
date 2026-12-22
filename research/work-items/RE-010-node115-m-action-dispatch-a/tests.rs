// SPDX-License-Identifier: MIT
use super::*;
use std::mem::{ManuallyDrop, MaybeUninit};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
static FREES: AtomicUsize = AtomicUsize::new(0);
fn name(s: &str) -> Name {
    Name(ManuallyDrop::new(s.to_owned()))
}
#[unsafe(export_name = "release")]
extern "C" fn free(p: *mut u8, n: usize, z: usize) {
    assert_eq!(z, 0);
    FREES.fetch_add(1, SeqCst);
    unsafe { drop(Vec::from_raw_parts(p, 0, n)) }
}
fn old(v: Option<Name>) -> Old {
    if let Some(v) = v {
        let mut v = ManuallyDrop::new(v);
        Old {
            cap: v.0.capacity(),
            ptr: MaybeUninit::new(v.0.as_mut_ptr()),
            len: MaybeUninit::new(v.0.len()),
        }
    } else {
        Old {
            cap: 1 << 63,
            ptr: MaybeUninit::uninit(),
            len: MaybeUninit::uninit(),
        }
    }
}
#[unsafe(export_name = "external_erase")]
fn remove(n: &mut Names, k: &Key) -> Old {
    if k[0] == 255 {
        panic!("erase control")
    }
    old(match n {
        Names::Tree(t) => t.remove(k),
        Names::Flat(q) => q
            .iter()
            .position(|r| r.0 == *k)
            .map(|i| q.remove(i).unwrap().1),
    })
}
#[unsafe(export_name = "external_upsert")]
fn insert(n: &mut Names, k: Key, v: Name) -> Old {
    match n {
        Names::Tree(t) => old(t.insert(k, v)),
        Names::Flat(_) => {
            let prior = remove(&mut *n, &k);
            if let Names::Flat(q) = n {
                q.push_back((k, v))
            }
            prior
        }
    }
}
fn run(s: &mut State, k: u8, v: Name, status: u16, frees: usize) {
    let before = FREES.load(SeqCst);
    let mut out = 0;
    let p = display(&mut out, s, [k; 20], v);
    assert_eq!(p, std::ptr::addr_of_mut!(out));
    assert_eq!((out, FREES.load(SeqCst) - before), (status, frees));
}
#[test]
fn handler() {
    let mut q = VecDeque::with_capacity(3);
    for i in 0..3 {
        q.push_back(([i; 20], name("abc")))
    }
    q.pop_front();
    q.push_back(([3; 20], name("xyz")));
    assert!(!q.as_slices().1.is_empty());
    for names in [
        Names::Tree(q.iter().map(|(k, v)| (*k, name(&v.0))).collect()),
        Names::Flat(q),
    ] {
        let mut s = State {
            names,
            prefix: [0; 2033],
        };
        run(&mut s, 3, name("xyz"), 0xe4, 1);
        run(&mut s, 4, name("abc"), 0xe4, 1);
        run(&mut s, 4, name("é"), 0xe3, 1);
        run(&mut s, 4, name(&"x".repeat(21)), 0xe2, 1);
        run(&mut s, 4, name(&"x".repeat(20)), 0x1a2, 0);
        run(&mut s, 4, name("XYZ"), 0x1a2, 1);
        run(&mut s, 4, name(""), 0x1a2, 1);
        run(&mut s, 4, name(""), 0x1a2, 0);
        let before = FREES.load(SeqCst);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            display(
                &mut 0,
                &mut s,
                [255; 20],
                Name(ManuallyDrop::new(String::with_capacity(7))),
            )
        }));
        assert!(r.is_err());
        assert_eq!(FREES.load(SeqCst), before + 1);
    }
}

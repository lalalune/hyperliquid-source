// MIT. Synthetic valid backing storage; external helpers are test contracts.
mod recovery;
use recovery::*;
use std::io::{self, BufRead};
use std::sync::atomic::{AtomicUsize, Ordering};
static CORRUPT: AtomicUsize = AtomicUsize::new(0);
unsafe fn w(p: *const u8, n: usize) -> usize {
    p.add(n).cast::<usize>().read()
}
#[no_mangle]
unsafe extern "C-unwind" fn funding_deque_find(p: *const u8, k: *const u64) -> Pair {
    let len = w(p, 24);
    let cap = w(p, 0);
    let base = w(p, 8) as *const u8;
    if CORRUPT.load(Ordering::Relaxed) == 2 {
        return Pair {
            flag: 0,
            index: len,
        };
    }
    for i in 0..len {
        if w(base, ((w(p, 16) + i) % cap) * 32) == *k as usize {
            return Pair { flag: 0, index: i };
        }
    }
    Pair { flag: 1, index: 0 }
}
#[no_mangle]
extern "C-unwind" fn funding_hash(a: u64, b: u64, k: u64) -> u64 {
    assert_eq!((a, b), (11, 29));
    k ^ a ^ b
}
#[no_mangle]
unsafe extern "C-unwind" fn funding_probe(p: *const u8, h: u64, k: *const u64) -> Pair {
    assert_eq!(h, *k ^ 11 ^ 29);
    if CORRUPT.load(Ordering::Relaxed) == 1 {
        return Pair {
            flag: 1,
            index: w(p, 16),
        };
    }
    let base = w(p, 8) as *const u8;
    for i in 0..w(p, 16) {
        if w(base, i * 24 + 8) == *k as usize {
            return Pair { flag: 1, index: i };
        }
    }
    Pair {
        flag: 0,
        index: usize::MAX,
    }
}
#[no_mangle]
extern "C-unwind" fn funding_bounds(i: usize, n: usize) -> ! {
    std::panic::panic_any((i, n))
}
#[no_mangle]
extern "C-unwind" fn funding_bad_clamp(_: f64, _: f64) -> ! {
    panic!("bad clamp")
}
fn node(key: usize, samples: &[f64]) -> Box<[usize; 58]> {
    let mut n = Box::new([0usize; 58]);
    n[1] = key;
    n[12] = samples.len();
    n[13] = samples.as_ptr() as usize;
    n[14] = samples.len();
    unsafe {
        n.as_mut_ptr()
            .cast::<u8>()
            .add(0x16a)
            .cast::<u16>()
            .write(1)
    }
    n
}
fn eval(layout: usize, mode: usize, key: u64, samples: &[f64], b: f64, c: f64, m: f64) -> Rate {
    let mut state = [0usize; 41];
    state[40] = 0.0005f64.to_bits() as usize;
    let mut entries = vec![[0usize; 3]; 9];
    for (j, (off, value)) in [(0x90, b), (0xd8, c), (0x48, m)].iter().enumerate() {
        let slice = &mut entries[j * 3..j * 3 + 3];
        for (r, k) in slice.iter_mut().zip([1, 42, 99]) {
            *r = [0, k, value.to_bits() as usize];
        }
        if mode == 4 {
            for row in slice.iter_mut() {
                row[1] += 1;
            }
        }
        state[off / 8 + 7] = 11;
        state[off / 8 + 8] = 29;
        match mode {
            0 => {}
            1 => {
                state[off / 8 + 1] = slice[1].as_ptr() as usize;
                state[off / 8 + 2] = 1;
            }
            2 | 4 => {
                state[off / 8 + 1] = slice.as_ptr() as usize;
                state[off / 8 + 2] = 3;
            }
            3 => {
                state[off / 8 + 1] = slice[0].as_ptr() as usize;
                state[off / 8 + 2] = 1;
            }
            _ => unreachable!(),
        }
    }
    let mut physical = [[0usize; 4]; 7];
    let mut root = node(42, if key == 42 { samples } else { &[] });
    let left = node(1, if key == 1 { samples } else { &[] });
    let right = node(99, if key == 99 { samples } else { &[] });
    if layout == 0 || layout == 5 {
        let head = 6;
        for (i, k) in [1, 42, 99].iter().enumerate() {
            let samples = if *k as u64 == key { samples } else { &[] };
            physical[(head + i) % 7] =
                [*k, samples.len(), samples.as_ptr() as usize, samples.len()];
        }
        state[36] = 7;
        state[37] = physical.as_ptr() as usize;
        state[38] = head;
        state[39] = if layout == 5 { 0 } else { 3 };
    } else {
        state[36] = 1usize << 63;
        state[37] = if layout == 4 {
            0
        } else {
            root.as_ptr() as usize
        };
        if layout == 3 {
            unsafe {
                root.as_mut_ptr()
                    .cast::<u8>()
                    .add(0x16a)
                    .cast::<u16>()
                    .write(3);
            }
            for (i, k) in [1, 42, 99].iter().enumerate() {
                let samples = if *k as u64 == key { samples } else { &[] };
                root[1 + i] = *k;
                root[12 + i * 3] = samples.len();
                root[13 + i * 3] = samples.as_ptr() as usize;
                root[14 + i * 3] = samples.len();
            }
        }
        if layout == 2 {
            state[38] = 1;
            root[46] = left.as_ptr() as usize;
            root[47] = right.as_ptr() as usize;
        }
    }
    unsafe { funding_native_rate(state.as_ptr().cast(), key) }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut cases = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<_> = line.split_whitespace().collect();
        let layout = v[0].parse().unwrap();
        let mode = v[1].parse().unwrap();
        let key = v[2].parse().unwrap();
        let f = |s: &str| f64::from_bits(u64::from_str_radix(s, 16).unwrap());
        let samples: Vec<_> = v[7..].iter().map(|s| f(s)).collect();
        let result = eval(layout, mode, key, &samples, f(v[3]), f(v[4]), f(v[5]));
        if v[6] == "none" {
            assert_eq!(result.present, 0)
        } else {
            assert_eq!(result.present, 1);
            let expected = f(v[6]);
            if expected.is_nan() {
                assert!(result.value.is_nan())
            } else {
                assert_eq!(result.value.to_bits(), expected.to_bits(), "case {cases}")
            }
        }
        cases += 1;
    }
    let missing = eval(0, 4, 42, &[0.001], 0.5, 0.9, 3.0);
    let fallback = eval(0, 0, 42, &[0.001], 0.5, 0.9, 3.0);
    assert_eq!(missing.present, 1);
    assert_eq!(missing.value.to_bits(), fallback.value.to_bits());
    CORRUPT.store(1, Ordering::Relaxed);
    let failure = std::panic::catch_unwind(|| eval(0, 2, 42, &[1.0], 0.0, 1.0, 1.0))
        .err()
        .unwrap();
    assert_eq!(*failure.downcast::<(usize, usize)>().unwrap(), (3, 3));
    CORRUPT.store(2, Ordering::Relaxed);
    assert_eq!(eval(0, 0, 42, &[1.0], 0.0, 1.0, 1.0).present, 0);
    println!("{cases} numeric/layout cases and 2 invalid-helper-result controls plus multi-entry config miss passed");
}

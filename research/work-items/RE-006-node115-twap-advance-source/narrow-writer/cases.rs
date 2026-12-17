use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
static FREES: AtomicUsize = AtomicUsize::new(0);
mod providers {
    use super::*;
    use std::alloc::{alloc, dealloc, Layout};
    #[no_mangle]
    extern "C" fn allocate(n: usize) -> *mut u8 {
        unsafe { alloc(Layout::array::<u8>(n).unwrap()) }
    }
    #[no_mangle]
    extern "C" fn release(p: *mut u8, n: usize, _: u32) {
        FREES.fetch_add(1, SeqCst);
        unsafe { dealloc(p, Layout::array::<u8>(n).unwrap()) }
    }
}

fn main() {
    use std::io::{self, BufRead};
    let mut c = Context {
        group: 1,
        opaque: [Pad::uninit(); 7],
        rows: vec![Asset {
            name: b"A\0Z".to_vec(),
            opaque: [Pad::uninit(); 5],
            decimals: 0,
        }],
    };
    let mut r = Input {
        asset: 10000,
        total: 0,
        price: 0,
        duration: 0.,
        flags: [3, 2, 1],
        millis: 77,
        filled: 0,
        value: 0,
        tail: [Pad::uninit(); 20],
        user: [4; 20],
    };
    for (i, line) in io::stdin().lock().lines().enumerate() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        c.rows[0].decimals = v[0] as u8;
        r.total = v[1];
        r.price = v[2];
        r.duration = f64::from_bits(v[3]);
        r.filled = v[4];
        r.value = v[5];
        let d = describe(&r, &c);
        assert_eq!(
            [
                d.total.to_bits(),
                d.price.unwrap_or_default().to_bits(),
                d.minutes,
                d.filled.to_bits(),
                d.value.to_bits()
            ],
            v[6..]
        );
        assert_eq!(d.price.is_some(), r.price != 0);
        assert_eq!(
            (d.marker, d.millis, d.flags, d.user),
            (2, 77, [1, 3, 2], [4; 20])
        );
        assert_eq!((d.name.0, d.name.2), (3, 3));
        assert_ne!(d.name.1, c.rows[0].name.as_mut_ptr());
        assert_eq!(unsafe { std::slice::from_raw_parts(d.name.1, 3) }, b"A\0Z");
        drop(d);
        assert_eq!(FREES.load(SeqCst), i + 1);
    }
    std::panic::set_hook(Box::new(|_| {}));
    for id in [9999, 10001, 20000, u64::MAX] {
        r.asset = id;
        for mask in 0..8 {
            r.total = mask & 1;
            r.filled = mask & 2;
            r.price = mask & 4;
            let res = std::panic::catch_unwind(|| describe(&r, &c));
            if mask == 0 {
                assert_eq!(res.unwrap().name.2, 0)
            } else {
                assert!(res.is_err())
            }
        }
    }
    r.asset = 10000;
    c.rows[0].decimals = 7;
    assert!(std::panic::catch_unwind(|| describe(&r, &c)).is_err());
    c.rows[0].name.clear();
    r.price = 0;
    assert_eq!(describe(&r, &c).name.2, 0);
    assert_eq!(FREES.load(SeqCst), 8193);
    println!("8192 oracle rows, 32 missing cases, precision unwind, empty row, 8193 frees");
}

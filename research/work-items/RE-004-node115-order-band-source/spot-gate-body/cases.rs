use spot::*;
use std::io::BufRead;
#[repr(C)]
struct Table {
    indices: [usize; 16],
    controls: [u8; 32],
}
impl Table {
    fn new(h: u64) -> Self {
        let mut t = Self {
            indices: [1; 16],
            controls: [255; 32],
        };
        let lane = (h & 15) as usize;
        t.controls[lane] = (h >> 57) as u8;
        t.controls[lane + 16] = t.controls[lane];
        t
    }
    fn map<T>(&self, rows: &[T], k0: u64) -> Map<T> {
        Map {
            cap: rows.len(),
            rows: rows.as_ptr(),
            count: rows.len(),
            table: [self.controls.as_ptr() as usize, 15, 0, 0],
            k0,
            k1: 2,
        }
    }
}
fn check(s: &State, a: u64, b: u64, p: f64, status: u16, bits: u64) {
    let mut out = Output {
        status: 0,
        percent: -42.,
    };
    let addr = std::ptr::addr_of!(out);
    // Both row arrays and the complete reverse-index tables live throughout main.
    let got = unsafe { spot_gate(&mut out, s, 1, 0, a, b, p) };
    assert!(std::ptr::eq(addr, got));
    assert_eq!(got.status, status);
    if status != 0x63 {
        assert_eq!(got.percent, -42.)
    } else if f64::from_bits(bits).is_nan() {
        assert!(got.percent.is_nan())
    } else {
        assert_eq!(got.percent.to_bits(), bits)
    }
}
fn main() {
    let tokens = [[0; 4], [1, 0, 0, 0]];
    let routes = [[0; 3], [0, 1, 2]];
    let mut assets = [[0; 20]; 2];
    assets[1][19] = 2;
    // Frozen RE-014 target-smoke rows 12 and 7.
    let r = Table::new(2927402915731482422);
    let t = Table::new(3060169812308438745);
    let mut s = State {
        pad: [0; 3],
        tokens: tokens.as_ptr(),
        len: 2,
        gap: [0; 6],
        routes: r.map(&routes, 7),
        skip: [0; 9],
        assets: t.map(&assets, 1),
        tail: [0; 28],
        excluded: Default::default(),
    };
    let run = |s: &State, a, status| check(s, a, 1, 0.5, status, 50f64.to_bits());
    run(&s, 99_999_000, 0x1a2);
    run(&s, 99_999_001, 0x100);
    s.assets.k0 = 2;
    s.assets.k1 = 1;
    run(&s, 99_999_000, 0x195);
    s.routes.k0 = 2;
    s.routes.k1 = 7;
    run(&s, 99_999_000, 0x63);
    s.routes = r.map(&routes[1..], 7);
    s.assets = t.map(&assets[1..], 1);
    run(&s, 99_999_001, 0x100);
    s.assets.count = 0;
    run(&s, 1, 0x195);
    s.routes.count = 0;
    s.excluded.extend(1..=128);
    run(&s, 1, 0x195);
    s.excluded.remove(&1);
    let mut count = 0;
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        if line.starts_with('#') {
            continue;
        }
        let mut f = line.split_whitespace();
        let a = f.next().unwrap().parse().unwrap();
        let b = f.next().unwrap().parse().unwrap();
        let mut hex = || u64::from_str_radix(f.next().unwrap(), 16).unwrap();
        check(
            &s,
            a,
            b,
            f64::from_bits(hex()),
            hex().try_into().unwrap(),
            hex(),
        );
        count += 1;
    }
    assert_eq!(count, 10000);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    s.len = 1;
    assert!(
        std::panic::catch_unwind(|| unsafe {
            spot_gate(
                &mut Output {
                    status: 0,
                    percent: 0.,
                },
                &s,
                1,
                0,
                1,
                1,
                0.,
            );
        })
        .is_err()
    );
    std::panic::set_hook(hook);
    println!("10000 numerical vectors, 7 metadata paths, token bounds panic passed");
}

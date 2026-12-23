use node115_spot_price_band::EXEMPT_KEYS;
use std::io::BufRead;

#[repr(C)]
struct Output {
    status: u16,
    percent: f64,
}

unsafe extern "Rust" {
    fn perp_gate<'a>(
        out: &'a mut Output,
        x: usize,
        y: usize,
        key: &[u8; 20],
        a: u64,
        b: u64,
        p: f64,
    ) -> &'a mut Output;
}

fn check(key: &[u8; 20], a: u64, b: u64, p: f64, status: u16, bits: u64) {
    let mut out = Output {
        status: 0,
        percent: -42.0,
    };
    let address = std::ptr::addr_of!(out);
    // Linked only to the two freshly compiled objects with this layout.
    let got = unsafe { perp_gate(&mut out, 0, 0, key, a, b, p) };
    assert!(std::ptr::eq(address, got));
    assert_eq!(got.status, status);
    if status == 0x1a2 {
        assert_eq!(got.percent, -42.0);
    } else if f64::from_bits(bits).is_nan() {
        assert!(got.percent.is_nan());
    } else {
        assert_eq!(got.percent.to_bits(), bits);
    }
}

fn main() {
    let mut count = 0;
    for row in std::io::stdin().lock().lines() {
        let line = row.unwrap();
        if line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let a = fields.next().unwrap().parse().unwrap();
        let b = fields.next().unwrap().parse().unwrap();
        let mut hex = || u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
        check(
            &[0; 20],
            a,
            b,
            f64::from_bits(hex()),
            hex().try_into().unwrap(),
            hex(),
        );
        count += 1;
    }
    assert_eq!(count, 10000);
    for key in EXEMPT_KEYS {
        check(&key, 0, 0, 0.5, 0x1a2, 0);
        for j in 0..20 {
            let mut changed = key;
            changed[j] ^= 1;
            check(&changed, 0, 0, 0.5, 0x63, 50f64.to_bits());
        }
    }
    println!("10000 numerical cases, 8 exemptions and 160 mutations passed");
}

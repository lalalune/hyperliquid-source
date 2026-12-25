use node115_decimal96_conversion::Decimal96;
use rust_decimal::{prelude::ToPrimitive, Decimal};
use std::io::{self, BufRead};

fn main() {
    let mut count = 0;
    let mut negative_zeros = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split('\t').collect();
        let n: u128 = fields[0].parse().unwrap();
        let scale: u8 = fields[1].parse().unwrap();
        let sign = fields[2] == "1";
        let expected = u64::from_str_radix(fields[3], 16).unwrap();
        let high = (n >> 64) as u32;
        let local = Decimal96::new(n as u64, high, scale, sign).unwrap();
        let mut vendor = Decimal::from_parts(n as u32, (n >> 32) as u32, high, sign, scale.into());
        // from_parts canonicalizes zero. Restore the input sign for this raw boundary.
        vendor.set_sign_negative(sign);
        assert_eq!(vendor.to_f64().unwrap().to_bits(), expected, "{line}");
        assert_eq!(local.to_f64().to_bits(), expected, "{line}");
        negative_zeros += usize::from(expected == (-0.0f64).to_bits());
        count += 1;
    }
    assert_eq!((count, negative_zeros), (3632, 28));
    println!("rust_decimal + Decimal96 + fixture bits agree {count}, negative zero {negative_zeros}");
}

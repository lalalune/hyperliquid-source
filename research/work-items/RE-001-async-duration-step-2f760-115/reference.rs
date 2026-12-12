use std::time::Duration;
fn main() {
    for sign in [0_u64, 1] {
        for exp in 0..=0x7ff {
            for frac in [
                0,
                1,
                2,
                0x0007_ffff_ffff_ffff,
                0x0008_0000_0000_0000,
                0x000f_ffff_ffff_ffff,
            ] {
                let bits = (sign << 63) | (exp << 52) | frac;
                match Duration::try_from_secs_f64(f64::from_bits(bits)) {
                    Ok(d) => println!("{bits:x} {} {}", d.as_secs(), d.subsec_nanos()),
                    Err(e) => println!("{bits:x} {}", e),
                }
            }
        }
    }
}

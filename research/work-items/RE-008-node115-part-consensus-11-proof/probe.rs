use timer::convert_seconds;

fn main() {
    for bits in [
        0x8000_0000_0000_0000,
        0x8000_0000_0000_0001,
        0xfff0_0000_0000_0000,
        0x43ef_ffff_ffff_ffff,
        0x43f0_0000_0000_0000,
        0x7ff0_0000_0000_0000,
        0x7ff8_0000_0000_0000,
        0xfff0_0000_0000_0001,
    ] {
        match convert_seconds(f64::from_bits(bits)) {
            Ok(t) => println!("{bits:016x} {} {}", t.seconds, t.nanoseconds),
            Err(e) => println!("{bits:016x} {e}|{e:>80}|{e:.55}"),
        }
    }
}

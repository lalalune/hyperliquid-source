use node115_spot_mark_codec::{PriceErrorDuration, PriceKey};
use std::io::{self, Write};

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for named in [false, true] {
        for bits in [0, 1 << 63, 0x7ff8_0000_0000_1234, 0x3ff0_0000_0000_0000] {
            for mask in 0..4 {
                for size in [19, 31, 32, 255, 256, 65535, 65536] {
                    let text = "x".repeat(size);
                    let value = PriceErrorDuration {
                        err_duration: f64::from_bits(bits),
                        first_err_time: (mask & 1 != 0).then_some(text.as_str()),
                        last_err_time: (mask & 2 != 0).then_some("2000-01-01T00:00:00"),
                    };
                    let mut bytes = Vec::new();
                    value
                        .append_entry(&mut bytes, PriceKey::NativePx, named)
                        .unwrap();
                    out.write_all(&bytes)?;
                }
            }
        }
    }
    Ok(())
}

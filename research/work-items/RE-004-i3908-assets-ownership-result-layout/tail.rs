// Independently authored numerical projection of the successful output tail. MIT.
// Inputs to this projection have already passed the caller's earlier checks.
use std::io::{self, Write};
fn main() {
    let scale = 100_000_000_000_000u64;
    let nums = [0, 1, (1u64 << 53)-1, 1u64 << 53, (1u64 << 53)+1,
                1u64 << 63, u64::MAX];
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut divisor = 1.0f64;
    for _decimals in 0..256 {
        for n in nums {
            for tag in [0u32, 1, 2, u32::MAX] {
                for bounded in [0, 1, scale-1, scale] {
                    let ratio = bounded as f64 / scale as f64;
                    let rate = 0.125f64; // Independent incoming helper result fixture.
                    let adjusted = (1.0 - n as f64 / scale as f64) * (rate * ratio);
                    let amount = n as f64 / divisor;
                    let tagged = (if tag == 1 { n as f64 } else { 0.0 }) / scale as f64;
                    for v in [ratio, rate, adjusted, amount, tagged] {
                        out.write_all(&v.to_bits().to_le_bytes()).unwrap();
                    }
                }
            }
        }
        divisor *= 10.0;
    }
}

use node115_claim_rewards::WriterSlot;
use std::io::{self, Write};
fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    std::panic::set_hook(Box::new(|_| {}));
    for mode in [0, 1, 2] {
        for day in [7u32, 8] {
            for seconds in (0u32..=90000).chain([921599, 921600, u32::MAX]) {
                let slot = WriterSlot {
                    backend: (),
                    period: 7,
                    flags: [mode, 12],
                };
                let mut now = [255; 12];
                now[..4].copy_from_slice(&day.to_le_bytes());
                now[4..8].copy_from_slice(&seconds.to_le_bytes());
                let code = std::panic::catch_unwind(|| slot.rotation(now, |_, _| ()))
                    .map_or(255, |r| {
                        r.map_or(0, |v| if v.flags[0] == 0 { 1 } else { 2 + v.flags[1] })
                    });
                out.write_all(&[code]).unwrap();
            }
        }
    }
}

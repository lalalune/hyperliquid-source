use node115_spot_mark_codec::{DurationField::*, PriceErrorDuration, PriceKey};
use std::io::{self, Write};
fn main() {
    let mut stdout = io::stdout().lock();
    for cap in (0..=8).chain([15, 16, 65535, 65536]) {
        let slots: Vec<_> = (0..cap)
            .map(|i| {
                (
                    PriceKey::NativePx,
                    PriceErrorDuration {
                        err_duration: i as f64,
                        first_err_time: None,
                        last_err_time: None,
                    },
                )
            })
            .collect();
        let heads = if cap <= 8 {
            0..cap.max(1)
        } else {
            cap - 1..cap
        };
        for head in heads {
            for len in (if cap <= 8 { 0 } else { cap })..=cap {
                for field in [Pxdg, Mpcg] {
                    for named in [false, true] {
                        let mut bytes = vec![];
                        let emitted = field
                            .append_ring(&mut bytes, &slots, head, len, named)
                            .unwrap();
                        stdout.write_all(&[emitted as u8]).unwrap();
                        stdout.write_all(&bytes).unwrap();
                    }
                }
            }
        }
    }
}

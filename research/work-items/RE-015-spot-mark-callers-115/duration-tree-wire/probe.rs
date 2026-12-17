use node115_spot_mark_codec::{DurationField::*, PriceErrorDuration, PriceKey, SpotMarkKind};
use std::{collections::BTreeMap, io::Write};
fn main() {
    let mut output = Vec::new();
    for n in [0, 1, 2, 11, 12, 15, 16, 257, 65535, 65536] {
        let mut tree = BTreeMap::new();
        for i in (0..n).rev() {
            let key = match i {
                0 => PriceKey::NativePx,
                1 => PriceKey::UsdtUsdcPx,
                _ => PriceKey::Pair(
                    (1u64 << 63) + 1 - (i - 2) / 3,
                    SpotMarkKind::ALL[(i % 3) as usize],
                ),
            };
            tree.insert(
                key,
                PriceErrorDuration {
                    err_duration: i as f64,
                    first_err_time: None,
                    last_err_time: None,
                },
            );
        }
        for field in [Pxdg, Mpcg] {
            for named in [false, true] {
                let offset = output.len();
                output.push(0);
                let present = field.append_tree(&mut output, &tree, named).unwrap();
                output[offset] = present as u8;
            }
        }
    }
    std::io::stdout().write_all(&output).unwrap();
}

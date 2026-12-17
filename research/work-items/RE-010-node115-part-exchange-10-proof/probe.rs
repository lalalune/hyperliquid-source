use node115_modify_window_admission::{admission::*, PackedTime, Window};
use std::io::{self, Write};

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for class in 0..=255 {
        for bits in 0..64 {
            for descriptor in [0x100000001, 2, 0x80000000] {
                let route = route(
                    class,
                    2 | (bits & 1),
                    2 | (bits >> 1 & 1),
                    descriptor,
                    (bits >> 2) & 3,
                    2 | u64::from(bits >> 4 & 1),
                    u64::from(bits >> 5) << 32,
                );
                out.write_all(match route {
                    Route::Direct => b"D",
                    Route::Windows => b"W",
                    Route::ClassTwoTransfer => b"T",
                })?;
            }
        }
    }
    for flag in 0..=255 {
        out.write_all(&[class_two_reverse_required(flag) as u8])?;
    }
    let now = PackedTime {
        year_ordinal_flags: 0xf6401a,
        seconds: 1,
        nanos: 0,
    };
    for mask in 0..4 {
        for start in [0, u64::MAX - 1, u64::MAX] {
            for initial in [0, u64::MAX - 1, u64::MAX] {
                let mut entry = start;
                let mut state = initial;
                let mut windows = [Window {
                    time: now,
                    count: 0,
                }; 2];
                let admitted = Admission {
                    windows: &mut windows,
                    entry_count: &mut entry,
                    state_count: &mut state,
                }
                .apply(now, [1000, 2000], [mask & 1, mask >> 1])
                .unwrap();
                out.write_all(&[admitted as u8])?;
                for word in [entry, state, windows[0].count, windows[1].count] {
                    out.write_all(&word.to_le_bytes())?;
                }
            }
        }
    }
    out.flush()
}

use node115_restart_threshold::{ReadyInputs, RestartStamp};

fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let table = &elf[0x46bcaa..0x46bcaa + 400];
    let mut cases = 0;
    let start = RestartStamp {
        date: 16,
        second: 59,
        nanos: 1_250_000_000,
    };
    for year in -400i32..800 {
        // Fixed ordinal 1. Use the observed table, independent of the Rust leap formula.
        let days = i128::from(year.div_euclid(400)) * 146097
            + i128::from(year.rem_euclid(400)) * 365
            + i128::from(table[year.rem_euclid(400) as usize]);
        for second in [0, 58, 59, 60, 659, 86399] {
            for nanos in [
                0, 1, 249999999, 250000000, 250000001, 999999999, 1000000000, 1250000000,
                1999999999,
            ] {
                let now = RestartStamp {
                    date: (year << 13) | 31,
                    second,
                    nanos,
                };
                let adjustment =
                    i128::from(second > 59) - i128::from(second < 59 && nanos >= 1000000000);
                let total = (days * 86400 + i128::from(second) - 59 + adjustment) * 1000000000
                    + i128::from(nanos)
                    - 1250000000;
                let expected = (
                    total.div_euclid(1000000000) as i64,
                    total.rem_euclid(1000000000) as i32,
                );
                assert_eq!(now.difference(start), Some(expected));
                let signed = (total / 1000000000) as f64 + (total % 1000000000) as f64 / 1e9;
                let ready = ReadyInputs::from_stamps(start, now, 1, false).unwrap();
                assert_eq!(
                    ready.elapsed_for_comparison.to_bits(),
                    signed.max(0.0).to_bits()
                );
                cases += 1;
            }
        }
    }
    println!("{{\"pairs_and_elapsed_bits_equal\":{cases},\"cases\":64800}}");
}

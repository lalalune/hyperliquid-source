use node115_funding_read_reset::{CollectedPremium, FundingTime, Row, SampleInterval, Sampling};
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let [date, seconds, nanos, period, last, n, m, mask, first, stop]: [u64; 10] = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mut state = Sampling {
            interval: SampleInterval {
                milliseconds: period.try_into().unwrap(),
                last_bucket: last,
            },
            first: FundingTime([first as u32, 99, 55]),
            latest: FundingTime([3, 12, 34]),
        };
        let mut rows: Vec<_> = (0..n)
            .map(|i| Row {
                group_word: i,
                item_count: 1,
                samples: [(7, vec![f64::from_bits(99)])].into(),
            })
            .collect();
        let ledgers: Vec<_> = (0..m)
            .map(|i| (1u64 << 63) + u64::from(mask >> i & 1 == 0))
            .collect();
        let mut diagnostics = 0;
        let mut calls = 0;
        let aux = state.try_sample(
            FundingTime([date as u32, seconds as u32, nanos as u32]),
            FundingTime([0xfd0016, 19, 777]),
            &mut rows,
            &ledgers,
            || diagnostics += 1,
            |index, row, &meta| {
                let i = index as u64;
                assert_eq!((calls, row.group_word), (i, i));
                calls += 1;
                if i == stop {
                    return Err(i);
                }
                let records = if i == 2 {
                    vec![]
                } else {
                    [
                        (7, 0, 101 + i),
                        (9, 1, 11 + i),
                        (7, 0, 201 + i),
                        (9, 5, 21 + i),
                        (7, 2, 0),
                        (7, 0, 401),
                    ]
                    .into_iter()
                    .map(|(key, tag, word)| CollectedPremium { key, tag, word })
                    .collect()
                };
                Ok((meta, records))
            },
        );
        let status = match aux {
            Err(index) => {
                assert_eq!(index, stop);
                2
            }
            Ok(Some(_)) => 1,
            Ok(None) => 0,
        };
        print!(
            "{line} {status} {} {diagnostics} {calls}",
            state.interval.last_bucket
        );
        for v in state.first.0.into_iter().chain(state.latest.0) {
            print!(" {v}");
        }
        for row in rows {
            assert_eq!(row.samples.len(), 1);
            let values = &row.samples[&7];
            print!(" {}", values.len());
            for v in values {
                print!(" {}", v.to_bits());
            }
        }
        println!();
    }
}

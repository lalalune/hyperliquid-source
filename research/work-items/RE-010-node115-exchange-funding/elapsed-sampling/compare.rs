use node115_funding_read_reset::{CollectedPremium, FundingTime, Row, SampleInterval, Sampling};
use node115_packed_date_difference::{Words, difference};

fn words(FundingTime([date_word, seconds_word, nanos_word]): FundingTime) -> Words {
    Words {
        date_word,
        seconds_word,
        nanos_word,
    }
}
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let time = |i: usize| FundingTime([v[i] as u32, v[i + 1] as u32, v[i + 2] as u32]);
        let mut state = Sampling {
            first: time(0),
            latest: FundingTime([0; 3]),
            interval: SampleInterval {
                milliseconds: 1000.try_into().unwrap(),
                last_bucket: 0,
            },
        };
        let mut rows = [Row {
            group_word: 0,
            item_count: 0,
            samples: Default::default(),
        }];
        let aux = state
            .sample(
                FundingTime([1970 << 13 | 17, 1, 1]),
                time(3),
                &mut rows,
                &[()],
                || panic!(),
                |_, _, _| {
                    (
                        1 << 63,
                        vec![CollectedPremium {
                            key: 9,
                            tag: 1,
                            word: 21,
                        }],
                    )
                },
            )
            .unwrap();
        assert_eq!(aux[&9], 21);
        let result = state.auxiliary_gate(f64::from_bits(v[6]), |a, b| {
            difference(words(a), words(b)).map(|d| (d.seconds, d.nanos))
        });
        let (status, bits) = result.map_or((2, 0), |(elapsed, pass)| {
            (u8::from(pass), elapsed.to_bits())
        });
        print!("{line}");
        for word in state.first.0.into_iter().chain(state.latest.0) {
            print!(" {word}");
        }
        println!(" {status} {bits}");
    }
}

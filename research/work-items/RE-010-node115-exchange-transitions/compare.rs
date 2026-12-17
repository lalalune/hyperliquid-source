//! Offline probe of the exchange crate. All inputs are synthetic.
#![forbid(unsafe_code)]
mod end_probe;
mod guard_probe;
use exchange::clock::ExchangeTime;
mod stake_probe;
use exchange::{
    assets::Pdi,
    begin_block::{Bucket, FundingRow},
    bole_liquidation::BeginBlockPhase,
    bole_reserve::{BoleMathError, ReserveRecord},
    dex_registry::schema::DexMetadata,
    funding_rate::Config,
    l1_shared::nonce_set::{clock_to_unix_millis, NonceReject, NonceRing},
    orchestrator::PerpDexClearinghouse,
    orchestrator::{Exchange, NonceCounters},
};
use std::io::{self, BufRead};

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn number(value: Result<u64, BoleMathError>) -> String {
    match value {
        Ok(v) => v.to_string(),
        Err(e) => format!("E{}", e as u8),
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let op = fields.next().unwrap();
        if matches!(op, "maintenance" | "oracle") {
            guard_probe::run(op, fields.map(|w| w.parse().unwrap()));
            continue;
        }
        if op == "end" {
            end_probe::run(fields);
            continue;
        }
        let raw = fields.next().unwrap();
        let mut words = fields.map(|w| w.parse::<u64>().unwrap());
        if op == "stake" {
            stake_probe::run(raw.parse().unwrap(), words);
            continue;
        }
        if op == "cooldown" {
            use exchange::stake_requirement::StakeClock;
            let read = |value: u64| u32::try_from(value).unwrap();
            let now = ExchangeTime::from_words([
                raw.parse().unwrap(),
                read(words.next().unwrap()),
                read(words.next().unwrap()),
            ])
            .unwrap();
            let disabled =
                ExchangeTime::from_words(std::array::from_fn(|_| read(words.next().unwrap())))
                    .unwrap();
            println!("{}", now.past_cooldown(disabled) as u8);
            continue;
        }
        if op == "guard" {
            let phase = BeginBlockPhase::SCHEDULE_ORDER[raw.parse::<usize>().unwrap()];
            let mut bucket = Bucket {
                interval_ms: words.next().unwrap().try_into().unwrap(),
                last_bucket: words.next().unwrap(),
            };
            let run =
                phase.advance_if_reached(&mut bucket, words.next().unwrap(), words.next().unwrap());
            println!(
                "{} {} {}",
                phase.bucket_offset(),
                run as u8,
                bucket.last_bucket
            );
            continue;
        }
        if op == "distribution" {
            let empty = Default::default();
            let row = FundingRow {
                group: Pdi(raw.parse().unwrap()),
                item_count: words.next().unwrap(),
                config: Config {
                    baselines: &empty,
                    multipliers: &empty,
                    correction_bounds: &empty,
                    default_correction_bound: f64::from_bits(words.next().unwrap()),
                },
                exclusions: &(0..words.next().unwrap())
                    .map(|_| words.next().unwrap())
                    .collect(),
            };
            let mut ch = PerpDexClearinghouse::default();
            for _ in 0..words.next().unwrap() {
                let k = words.next().unwrap();
                let samples = (0..words.next().unwrap())
                    .map(|_| f64::from_bits(words.next().unwrap()))
                    .collect();
                ch.funding_samples.insert(k, samples);
            }
            assert!(words.next().is_none());
            let mut ex = Exchange::new();
            let pdi = ex
                .dex_registry
                .register_main(
                    DexMetadata::Main {
                        asset_to_recent_oi: vec![],
                        override_max_oi_per_second: vec![],
                        reset_recent_oi_bucket_guard: Default::default(),
                        assets_at_open_interest_cap: Default::default(),
                    },
                    ch,
                )
                .unwrap();
            let mut bucket = Bucket {
                interval_ms: 1.try_into().unwrap(),
                last_bucket: 0,
            };
            let mut calls = 0;
            let batch = ex
                .begin_block_with_funding(1, 1, &mut bucket, &[row], |_, _, rates| {
                    calls += 1;
                    print!("{}", rates.len());
                    for (key, rate) in rates {
                        print!(" {key} {}", rate.to_bits());
                    }
                    Ok::<_, ()>(())
                })
                .unwrap()
                .unwrap();
            assert_eq!(calls, 1);
            print!(" {}", batch.missing_keys.len());
            for key in batch.missing_keys {
                print!(" {key}");
            }
            let store = &ex
                .dex_registry
                .get(pdi)
                .unwrap()
                .clearinghouse
                .funding_samples;
            print!(" {}", store.len());
            for (key, vec) in store {
                assert!(vec.is_empty());
                print!(" {key}");
            }
            println!();
            continue;
        }
        if op == "nonce" {
            let mut ex = Exchange::new();
            let selector = bytes(raw);
            let key = [0x42; 20];
            ex.nonce_counters = NonceCounters {
                attempts: words.next().unwrap(),
                successes: words.next().unwrap(),
            };
            let date = words.next().unwrap() as u32;
            let time = clock_to_unix_millis(
                (date as i32) >> 13,
                (date >> 4) & 511,
                words.next().unwrap() as u32,
                words.next().unwrap() as u32,
            );
            ex.begin_block(1, time);
            let nonce = words.next().unwrap();
            ex.nonces
                .insert(key, NonceRing::from_deserialized(words.collect()).unwrap());
            match ex.admit_nonce_for(&selector, &key, nonce) {
                Ok(_) => print!("418"),
                Err(e) => {
                    print!("{}", e.tag());
                    match e {
                        NonceReject::BelowRingFloor { nonce, floor } => print!(" {nonce} {floor}"),
                        NonceReject::BelowLowerBound { nonce, lower } => print!(" {nonce} {lower}"),
                        NonceReject::AboveUpperBound { nonce, upper } => print!(" {nonce} {upper}"),
                        NonceReject::Duplicate { nonce } => print!(" {nonce}"),
                        NonceReject::TooManyPendingNonces => unreachable!(),
                    }
                }
            }
            assert_eq!(ex.nonces.len(), 1);
            print!(
                " {} {}",
                ex.nonce_counters.attempts, ex.nonce_counters.successes
            );
            for n in ex.nonces[&key].iter() {
                print!(" {n}");
            }
            println!();
            continue;
        }
        let mut record = ReserveRecord(bytes(raw));
        if op == "accrue" {
            let time = std::array::from_fn(|_| u32::try_from(words.next().unwrap()).unwrap());
            let result = record.accrue_interest(time, words.next().unwrap());
            for byte in record.0 {
                print!("{byte:02x}");
            }
            println!(
                " {} {}",
                result.indices_updated as u8,
                result.pending_overflow as u8 + result.paid_overflow as u8
            );
        } else {
            let r = record.state();
            let value = match op {
                "scaled" => number(r.utilization_scaled()),
                "bps" => number(r.utilization_bps()),
                "float" => number(r.utilization_f64().map(f64::to_bits)),
                "rate_bps" => r.yearly_borrow_rate_bps().to_string(),
                "rate_float" => r.yearly_borrow_rate_f64().to_bits().to_string(),
                "equity" => number(r.protocol_equity_and_solvency_check()),
                "delta" => number(r.max_delta_wei_for_target_utilization(
                    words.next().unwrap() != 0,
                    words.next().unwrap(),
                )),
                _ => panic!("unknown case"),
            };
            println!("{value}");
        }
        assert!(words.next().is_none());
    }
}

//! Feed two begin clocks and one finish to the actual Rust streams in a fresh home.
use global_constants::AwsName;
use node_runtime::stream_msg::{AbciDriver, AbciLatencyMetric::*, AbciTimingInput, AbciTimingLog};
use node115_base::time::NaiveDateTime;
use std::{
    fs,
    io::{self, BufRead},
};

fn main() {
    let root = std::env::args().nth(1).unwrap();
    for (index, line) in io::stdin().lock().lines().enumerate() {
        let line = line.unwrap();
        let mut it = line.split_whitespace();
        let mut take = || it.next().unwrap();
        let driver = match take() {
            "fast" => AbciDriver::Fast,
            "slow" => AbciDriver::Slow,
            _ => unreachable!(),
        };
        let aws = AwsName::from_discriminant(take().parse().unwrap()).unwrap();
        let previous: NaiveDateTime = take().parse().unwrap();
        let start = take().parse().unwrap();
        let block_time = take().parse().unwrap();
        let end = take().parse().unwrap();
        assert_eq!(take(), "1");
        let input = AbciTimingInput {
            hardfork_version: take().parse().unwrap(),
            height: take().parse().unwrap(),
            evm_block_num: take().parse().unwrap(),
            block_time,
        };
        assert_eq!(it.next(), None);
        let home = format!("{root}/{index}");
        fs::create_dir(&home).unwrap();
        let mut ticks = [previous; 8]
            .into_iter()
            .chain([previous, start, start, end, end, end]);
        let mut log = AbciTimingLog::open(
            driver,
            aws,
            &home,
            || ticks.next().unwrap(),
            || unreachable!(),
        );
        log.begin_block();
        log.begin_block();
        let record = log.finish_block(input).unwrap();
        let path = log
            .directory()
            .strip_prefix(&format!("{home}/data/"))
            .unwrap();
        let day = end.format("%Y%m%d").to_string();
        let bytes = fs::read_to_string(format!("{}/{day}", log.directory())).unwrap();
        assert_eq!(
            bytes,
            format!("{}\n", serde_json::to_string(&record).unwrap())
        );
        let observers = [BeginInterval, BlockDelay, ApplyDuration].map(|key| {
            let obs = log.observer(key);
            let tot = obs.day_totals();
            (
                &obs.name,
                obs.mode,
                obs.primary_seconds.to_bits(),
                obs.secondary_seconds.map(f64::to_bits),
                tot.count,
                tot.calls,
                tot.sum.to_bits(),
            )
        });
        println!(
            "{}\t{}\t{}\t{}\t{}",
            aws.as_str(),
            path,
            day,
            serde_json::to_string(&observers).unwrap(),
            bytes.strip_suffix('\n').unwrap()
        );
        drop(log);
        assert_eq!(ticks.next(), None);
    }
}

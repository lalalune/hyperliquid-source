//! Offline input-only client. Emit exact observer bits and the ordered JSON record.
use node_runtime::stream_msg::{AbciLatencyMetric, AbciLatencySampler, AbciTimingInput};
use node115_base::time::NaiveDateTime;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap();
        let previous = next();
        let start = next();
        let block_time = next().parse::<NaiveDateTime>().unwrap();
        let end = next().parse::<NaiveDateTime>().unwrap();
        let record_delay = next() == "1";
        let block = AbciTimingInput {
            hardfork_version: next().parse().unwrap(),
            height: next().parse().unwrap(),
            evm_block_num: next().parse().unwrap(),
            block_time,
        };
        assert!(fields.next().is_none());
        let mut sampler = AbciLatencySampler::new(1);
        let mut events = Vec::new();
        let mut emit = |key, seconds: f64| {
            let tag = match key {
                AbciLatencyMetric::BeginInterval => "I",
                AbciLatencyMetric::BlockDelay => "B",
                AbciLatencyMetric::ApplyDuration => "A",
            };
            events.push((tag, seconds.to_bits()));
        };
        if previous != "-" {
            sampler.begin_block_at(previous.parse().unwrap(), &mut emit);
        }
        if start != "-" {
            sampler.begin_block_at(start.parse().unwrap(), &mut emit);
        }
        let timing = sampler.finish_block_at(block, end, record_delay, emit, None);
        println!(
            "{}\t{}",
            serde_json::to_string(&events).unwrap(),
            serde_json::to_string(&timing).unwrap()
        );
    }
}

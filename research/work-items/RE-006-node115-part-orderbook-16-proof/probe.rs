use node115_assets::qtys::{Ntl, OverflowKind, Px, RecordingOverflowSink, Sz};
use node115_orderbook::impact_walk_levels;
use std::io::stdin;

fn main() {
    for line in stdin().lines() {
        let args: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let [first, price, size, target] = args[..] else {
            panic!()
        };
        let mut sink = RecordingOverflowSink::default();
        let px = impact_walk_levels(
            [(Px(0), Sz(first)), (Px(price), Sz(size))],
            Ntl(target),
            &mut sink,
        );
        assert!(sink.events.iter().all(|e| *e == OverflowKind::UnsignedAdd));
        println!("{} {}", px.map_or(0, |p| p.raw()), sink.events.len());
    }
}

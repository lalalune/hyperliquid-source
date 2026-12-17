use node115_snapshot_selectors::*;
use std::io::{self, BufRead};

struct Fixture {
    outputs: [u64; 12],
    converted: [u64; 9],
    index: usize,
    result: [u8; 112],
    storage: Option<[u64; 2]>,
}
impl SelectorEffects for Fixture {
    fn parse(&mut self, _: u64, _: [u64; 3]) -> [u8; 112] {
        self.result
    }
    fn allocate_pair(&mut self) -> Option<&mut [u64; 2]> {
        self.storage.as_mut()
    }
    fn allocation_failure(&mut self, _: usize, _: usize) {}
    fn release(&mut self, _: [u64; 3]) {}
    fn exit(&mut self, _: &[u8], _: ExitPrefix) {}
    fn consume(&mut self, va: u64, pair: [u64; 2]) {
        assert_eq!(self.storage, Some(pair));
        print!("{va} {pair:?} ");
    }
}
impl JoinEffects for Fixture {
    fn consumer_results(&mut self) -> (SnapshotRecord, [SnapshotRecord; 3]) {
        (
            self.outputs[..3].try_into().unwrap(),
            core::array::from_fn(|i| self.outputs[3 + i * 3..6 + i * 3].try_into().unwrap()),
        )
    }
    fn transform(&mut self, va: u64, input: SnapshotRecord, flag: u8, cb: u64) -> SnapshotRecord {
        print!("{va} {input:?} {flag} {cb} ");
        self.index += 3;
        self.converted[self.index - 3..self.index]
            .try_into()
            .unwrap()
    }
    fn insert(&mut self, va: u64, first: SnapshotRecord, input: JoinInput) -> u64 {
        print!("{va} {first:?} ");
        match input {
            JoinInput::Short { marker, records } => print!("{marker} {:?} ", records.concat()),
            JoinInput::Full(records) => print!("{:?} ", records.concat()),
        }
        self.outputs[0]
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let r: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let mut raw = [0; 27];
        raw[24..].copy_from_slice(&[r[1] as u8, r[2] as u8, r[3] as u8]);
        let mut fx = Fixture {
            result: [0; 112],
            storage: Some([0; 2]),
            outputs: r[6..18].try_into().unwrap(),
            converted: r[18..27].try_into().unwrap(),
            index: 0,
        };
        fx.result[..2].copy_from_slice(&418u16.to_le_bytes());
        fx.result[8..16].copy_from_slice(&r[4].to_le_bytes());
        fx.result[16..24].copy_from_slice(&r[5].to_le_bytes());
        let which = [WrapperKind::First, WrapperKind::Second][r[0] as usize];
        let j = join_selector(which, &raw, 0, 0, &mut fx).unwrap();
        println!("{:?} {} {:?}", j.worker, j.result_word, j.retained);
    }
}

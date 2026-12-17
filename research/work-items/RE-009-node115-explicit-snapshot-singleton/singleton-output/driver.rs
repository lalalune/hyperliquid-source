use node115_snapshot_selectors::*;
use std::io::{self, BufRead};

struct Case {
    slot: Option<[u64; 2]>,
    third: SnapshotRecord,
    result: u64,
    handle: u64,
    calls: usize,
}
impl SelectorEffects for Case {
    fn parse(&mut self, _: u64, _: [u64; 3]) -> [u8; 112] {
        let mut v = [0; 112];
        v[..2].copy_from_slice(&418u16.to_le_bytes());
        v
    }
    fn allocate_pair(&mut self) -> Option<&mut [u64; 2]> {
        self.slot.as_mut()
    }
    fn allocation_failure(&mut self, _: usize, _: usize) {
        panic!()
    }
    fn release(&mut self, args: [u64; 3]) {
        print!("free {args:?} ")
    }
    fn exit(&mut self, _: &[u8], _: ExitPrefix) {
        panic!()
    }
    fn consume(&mut self, _: u64, pair: [u64; 2]) {
        assert_eq!(self.slot, Some(pair));
        self.calls += 1
    }
}
impl JoinEffects for Case {
    fn consumer_results(&mut self) -> (SnapshotRecord, [SnapshotRecord; 3]) {
        assert_eq!(self.calls, 2);
        ([0; 3], [[0; 3], [0; 3], self.third])
    }
    fn transform(&mut self, _: u64, v: SnapshotRecord, _: u8, _: u64) -> SnapshotRecord {
        v
    }
    fn insert(&mut self, _: u64, _: SnapshotRecord, _: JoinInput) -> u64 {
        self.result
    }
}
impl OutputEffects for Case {
    fn discard_insert_result(&mut self, va: u64) {
        print!("result {va} ")
    }
    fn discard_field(&mut self, va: u64, address: u64) {
        print!("field {va} {address} ")
    }
    fn release_pair(&mut self, bytes: u64, extra: u64) {
        assert_eq!(self.slot.take(), Some([0; 2]));
        print!("pair {bytes} {extra} ")
    }
    fn output(&mut self, c: SnapshotOutput) -> u64 {
        assert!(self.slot.is_none());
        print!(
            "output {} {} {:?} {:?} ",
            c.callee_va, c.descriptor_va, c.arguments, c.context
        );
        self.handle
    }
    fn invoke_first_slot(&mut self, h: u64) {
        print!("slot {h} ")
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
        raw[25] = r[1] as u8;
        raw[26] = r[2] as u8;
        let mut fx = Case {
            slot: Some([99; 2]),
            third: r[3..6].try_into().unwrap(),
            result: r[6],
            handle: r[7],
            calls: 0,
        };
        let which = [WrapperKind::First, WrapperKind::Second][r[0] as usize];
        output_selector(which, &raw, r[8], r[9], [r[10], r[11]], &mut fx).unwrap();
        println!("done");
    }
}

use node115_snapshot_selectors::*;
use std::io::{self, BufRead};

struct Fixture {
    result: [u8; 112],
    storage: Option<[u64; 2]>,
}
impl SelectorEffects for Fixture {
    fn parse(&mut self, va: u64, words: [u64; 3]) -> [u8; 112] {
        print!("parse {va} {words:?} ");
        self.result
    }
    fn allocate_pair(&mut self) -> Option<&mut [u64; 2]> {
        print!("alloc ");
        self.storage.as_mut()
    }
    fn allocation_failure(&mut self, align: usize, size: usize) {
        print!("failed {align} {size} ");
    }
    fn release(&mut self, args: [u64; 3]) {
        print!("release {args:?} ");
    }
    fn exit(&mut self, record: &[u8], prefix: ExitPrefix) {
        print!("exit {prefix:?} ");
        for byte in record {
            print!("{byte:02x}");
        }
        print!(" ");
    }
    fn consume(&mut self, va: u64, pair: [u64; 2]) {
        assert_eq!(self.storage, Some(pair));
        print!("consume {va} {pair:?} ");
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let row: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let mut raw = [0; 27];
        for (slot, word) in raw.chunks_exact_mut(8).zip(&row[1..4]) {
            slot.copy_from_slice(&word.to_le_bytes());
        }
        raw[26] = row[4] as u8;
        let mut fx = Fixture {
            result: [0; 112],
            storage: (row[5] != 0).then_some([0; 2]),
        };
        for (out, b) in fx.result.iter_mut().zip(&row[6..]) {
            *out = *b as u8;
        }
        let result = advance_selector(
            [WrapperKind::First, WrapperKind::Second][row[0] as usize],
            &raw,
            1,
            42,
            &mut fx,
        );
        match result {
            SelectorOutcome::Deferred(_) => println!("Deferred"),
            other => println!("{other:?}"),
        }
    }
}

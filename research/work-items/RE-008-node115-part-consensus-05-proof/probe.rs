#[path = "../../../src/node115-adjacent-last/caller.rs"]
mod caller;
use caller::{compact_for_storage, sort_plan, SortPlan, Storage};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let n: usize = line.unwrap().parse().unwrap();
        match sort_plan(n) {
            SortPlan::Skip => print!("skip"),
            SortPlan::Insertion => print!("insert"),
            SortPlan::Stack { flag } => print!("stack 128 {}", u8::from(flag)),
            SortPlan::Heap { bytes } => print!("heap {bytes}"),
            SortPlan::CapacityOverflow => print!("overflow"),
        }
        if n <= 129 {
            for duplicate in [false, true] {
                let mut rows = vec![[0; 32]; n];
                for (i, row) in rows.iter_mut().enumerate() {
                    row[19] = if duplicate { i.saturating_sub(1) } else { i } as u8;
                    row[20] = i as u8;
                }
                let (kind, len) = match compact_for_storage(&mut rows) {
                    Storage::Ring(n) => ("ring", n),
                    Storage::Tree(n) => ("tree", n),
                };
                print!(" {kind} {len} {}", rows.first().map_or(0, |r| r[20]));
            }
        }
        println!();
    }
}

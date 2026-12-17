use node115_snapshot_selectors::{dispatch, NextStage, SpecialCapacity, WrapperKind};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let which = [WrapperKind::First, WrapperKind::Second][v[0] as usize];
        let mut input = [0; 27];
        input[..8].copy_from_slice(&v[1].to_le_bytes());
        let route = dispatch(which, &input, 0, 0);
        let mut accesses = Vec::new();
        let outcome = route.special_capacity([v[2], u64::MAX, v[3]], |address| {
            accesses.push(address);
            match address {
                0x1010 => v[4],
                0x1018 => v[5],
                0x2010 => v[6],
                0x2018 => 0,
                _ => panic!("unexpected read {address:x}"),
            }
        });
        if let NextStage::SpecialBuilder { offset, builder_va } = route.next {
            print!("{offset:x} {builder_va:x} ");
        }
        match outcome {
            None => print!("other"),
            Some(SpecialCapacity::Skip) => print!("skip"),
            Some(SpecialCapacity::Reserve {
                helper_va,
                additional,
                alignment,
                stride,
            }) => {
                print!("reserve {helper_va:x} {additional} {alignment} {stride}");
            }
            Some(SpecialCapacity::Overflow {
                location_va,
                call_slot_va,
            }) => {
                print!("overflow {location_va:x} {call_slot_va:x}");
            }
        }
        for a in accesses {
            print!(" {a:x}");
        }
        println!();
    }
}

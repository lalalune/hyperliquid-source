// SPDX-License-Identifier: MIT
mod state;
use state::{Failure::*, restore_array};
use std::cell::Cell;
use std::io::{self, BufRead};

struct Probe<'a>(&'a Cell<u8>, u64);
impl Drop for Probe<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (ok, hex) = line.split_once(' ').unwrap();
        let input: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut rest = input.as_slice();
        let drops = Cell::new(0);
        let mut depth = 0;
        let mut height = None;
        let result = restore_array(
            &mut rest,
            |cursor, d| {
                depth = d;
                if ok == "0" {
                    return Err(6);
                }
                // One opaque token substitutes for a successfully decoded Exchange.
                *cursor = &cursor[1..];
                Ok(Probe(&drops, 4294967301))
            },
            |child| {
                assert_eq!(drops.get(), 0);
                height = Some(child.1);
            },
        );
        let code = match result {
            Ok(()) => "9",
            Err(MissingMarker) => "0",
            Err(OtherArm(_)) => "other",
            Err(ShortCount) => "1",
            Err(Empty) => "6",
            Err(Child(6)) => "6",
            Err(Excess { consumed: 1 }) => "4/1",
            _ => panic!(),
        };
        println!(
            "{code} {} {depth} {} {}",
            rest.len(),
            drops.get(),
            height.unwrap_or_default()
        );
    }
}

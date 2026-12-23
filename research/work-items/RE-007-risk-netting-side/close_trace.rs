// SPDX-License-Identifier: MIT
// Standalone observation harness. The build script stops the Rust transition
// at the residual join. The archive used for byte comparisons stays intact.
use std::io::{self, BufRead};
use std::num::NonZeroU32;

#[derive(Clone, Copy)]
enum Leverage {
    Cross(NonZeroU32),
    Isolated { leverage: NonZeroU32, raw_usd: i64 },
}
#[derive(Clone, Copy)]
#[repr(C)]
struct Position {
    leverage: Leverage,
    size: i64,
    fields: [u64; 4],
    table: u32,
}

mod math;

fn balance_limit() {
    print!(" B");
}
fn notional_limit() {
    print!(" N");
}
fn size_change() {
    panic!("opposite signs")
}
fn size_limit() {
    panic!("past join")
}

fn main() {
    for line in io::stdin().lock().lines() {
        let input = line.unwrap();
        let mut args = input.split_whitespace();
        let mut next = || args.next().unwrap();
        let size: i64 = next().parse().unwrap();
        let delta: i64 = next().parse().unwrap();
        let price = next().parse().unwrap();
        let raw_usd = next().parse().unwrap();
        let cash = next().parse().unwrap();
        assert!(args.next().is_none());
        assert!(size != 0 && delta != 0 && (size > 0) != (delta > 0));
        let position = Position {
            leverage: Leverage::Isolated {
                leverage: NonZeroU32::MIN,
                raw_usd,
            },
            size,
            fields: [0; 4],
            table: 0,
        };
        match math::transition(position, price, delta, cash, 0, 0) {
            None => println!(" reject"),
            Some((row, balance)) => {
                let Leverage::Isolated { raw_usd, .. } = row.leverage else {
                    unreachable!()
                };
                println!(" join {balance} {raw_usd}");
            }
        }
    }
}

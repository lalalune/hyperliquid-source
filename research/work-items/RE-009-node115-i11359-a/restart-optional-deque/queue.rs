// SPDX-License-Identifier: MIT
use std::collections::VecDeque;

fn main() {
    for cap in 0..=8u64 {
        for head in 0..=cap {
            for len in 0..=cap {
                for phase in 0..5 {
                    let mut slots: VecDeque<_> = (0..cap).collect();
                    slots.rotate_left(head as usize);
                    slots.truncate(len as usize);
                    print!("{cap} {head} {len} {phase}");
                    for j in slots {
                        let count = [None, Some(0u64), Some(1), Some(7), Some(u64::MAX)]
                            [(j as usize + phase) % 5];
                        print!(" v{}", 0x100008 + j * 40);
                        if let Some(n) = count.filter(|&n| n != 0) {
                            print!(" r{},{}", 0x400000 + 256 * j, n.wrapping_mul(24));
                        }
                    }
                    if cap > 0 {
                        print!(" r1048576,{}", cap * 40);
                    }
                    println!();
                }
            }
        }
    }
}

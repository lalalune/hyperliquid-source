// SPDX-License-Identifier: MIT
// A release trace for initialized slots of the two observed ring layouts.
fn main() {
    for (width, offset, unit) in [(48u64, 24, 1u64), (40, 16, 96)] {
        for cap in 0..=8u64 {
            for head in 0..=cap {
                for len in 0..=cap {
                    for pattern in 0..3 {
                        print!("{width} {cap} {head} {len} {pattern}");
                        for k in 0..len {
                            let slot = (head + k) % cap;
                            let field = 0x100000 + width * slot + offset;
                            print!(" v{field}");
                            let n = match pattern {
                                0 => slot + 1,
                                1 if slot % 2 == 0 => 0,
                                1 => u64::MAX,
                                _ => 0,
                            };
                            if n != 0 {
                                print!(" r{},{}", 0x400000 + 128 * slot, n.wrapping_mul(unit));
                            }
                        }
                        if cap != 0 {
                            print!(" r{},{}", 0x100000, cap * width);
                        }
                        println!();
                    }
                }
            }
        }
    }
}

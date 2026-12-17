use node115_wide_byte_select::{ScratchEffect, dispatch_byte};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        let depth = fields[0].parse().unwrap();
        let gas = fields[1].parse().unwrap();
        let mut slots = [[0u8; 32]; 4];
        for (i, byte) in slots.iter_mut().flatten().enumerate() {
            *byte = u8::from_str_radix(&fields[2][2 * i..2 * i + 2], 16).unwrap();
        }
        let step = dispatch_byte(&mut slots, depth, 0x1234, gas).unwrap();
        print!(
            "{} {} {} {} {} ",
            step.next_ip,
            step.gas_after_sub,
            step.depth_after,
            step.status,
            u8::from(step.scratch == ScratchEffect::Zeroed24Bytes)
        );
        for byte in slots.iter().flatten() {
            print!("{byte:02x}");
        }
        println!();
    }
}

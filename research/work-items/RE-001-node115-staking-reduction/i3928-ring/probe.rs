use node115_staking_projection::project_ring;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let head = words.next().unwrap() as usize;
        let len = words.next().unwrap() as usize;
        let slots: Vec<_> = words
            .map(|v| {
                let mut raw = [0xab; 32];
                raw[24..].copy_from_slice(&v.to_le_bytes());
                raw
            })
            .collect();
        let row = project_ring(
            &slots,
            head,
            len,
            std::array::from_fn(|i| i as u8),
            std::array::from_fn(|i| i as u8 + 20),
        )
        .unwrap();
        for b in row.to_bytes() {
            print!("{b:02x}");
        }
        println!();
    }
}

use node115_fee_active_scaling::fill_distribution;
use std::io::{self, BufRead};

fn key(bytes: [u8; 20]) {
    for b in bytes {
        print!("{b:02x}");
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut side = [0; 176];
        for chunk in side.chunks_exact_mut(8) {
            chunk.copy_from_slice(&w.next().unwrap().to_le_bytes());
        }
        let dst = w.next().unwrap();
        let out = fill_distribution(
            &side,
            |n| {
                print!("A{n} ");
                dst
            },
            |d, s, n| print!("C{d},{s},{n} "),
        );
        match out {
            Err(e) => println!("E{},{}", e.alignment, e.bytes),
            Ok(None) => println!("skip"),
            Ok(Some(d)) => {
                print!("{} {} {} ", d.gross, d.rebate, d.protocol);
                if let Some((amount, to)) = d.primary {
                    print!("P{amount},");
                    key(to);
                }
                if let Some(e) = d.secondary {
                    print!("S{},{},{},", e.cursor, e.end, e.remaining);
                    key(e.destination);
                }
                if let Some(h) = d.release {
                    print!("F{},{}", h.address, h.bytes);
                }
                println!();
            }
        }
    }
}

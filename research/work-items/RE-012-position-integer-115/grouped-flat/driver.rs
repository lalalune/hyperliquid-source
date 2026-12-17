use asset::Assets;
use selection::Selected;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let l = line.unwrap();
        let mut fields = l.split_whitespace();
        let mut read = || fields.next().unwrap().parse::<i64>().unwrap();
        let size = read().try_into().unwrap();
        let mark = read() as u64;
        let scan_word = Some(read());
        let helper = read();
        let mut a = [[0; 32]; 2];
        a[1][29] = read() as u8;
        let assets = Assets {
            group: read() as u64,
            rows: &a[..read() as usize],
            regions: &Default::default(),
        };
        let p = Selected {
            size,
            mark,
            scan_word,
            group: 1,
            index: 1,
            tag: 0,
        };
        let head = read() as usize;
        let live = read() as usize;
        let mut slots = [[0; 40]; 4];
        for slot in &mut slots {
            slot[..8].copy_from_slice(&read().to_le_bytes());
            slot[24..32].copy_from_slice(&read().to_le_bytes());
            slot[32] = read() as u8;
        }
        match grouped_scan::flat(&p, &slots, head, live, &assets, helper) {
            Ok(Some(x)) => println!("{}", x.to_bits()),
            Ok(None) => println!("miss"),
            Err(e) => println!("{e:?}"),
        }
    }
}

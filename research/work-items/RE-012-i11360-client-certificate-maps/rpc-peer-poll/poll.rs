use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let fields: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let [elapsed, worker, status, refs] = fields[..] else {
            panic!()
        };
        let pending = elapsed == 0;
        if !pending && status != 0 {
            println!("error");
            continue;
        }
        let restore = if pending && worker == 1 {
            u16::from_le_bytes([1, 1])
        } else {
            0
        };
        let tag = if pending { 3 } else { 1 };
        let drops = u64::from(!pending);
        let count = refs.checked_sub(2 * drops).unwrap();
        let continuation = if pending { 0x5a888d2 } else { 0x5a85306 };
        println!(
            "{} {restore} {count} {drops} {tag} {tag} {continuation:x}",
            u8::from(pending)
        );
    }
}

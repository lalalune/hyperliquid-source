// MIT. Independent #115 fee-history cleanup event model.
use std::io::{self, BufRead};

fn cleanup(flags: u8, counts: &[u64]) -> Vec<String> {
    let live = |bit: usize| flags & (1u8 << bit) != 0;
    let mut events = Vec::new();
    if live(0) {
        events.push("field128".into());
    }
    events.push("2e9=0".into());
    for (i, (&count, stride)) in counts.iter().zip([8, 16, 8, 16, 8, 8, 8]).enumerate() {
        let allocated = match i {
            4 | 6 => (count as i64) > 0,
            5 => count != 0 && count != 1 << 63,
            _ => count != 0,
        };
        if live(i + 1) && allocated {
            events.push(format!("free{}:{}", i, count.wrapping_mul(stride)));
        }
        match i {
            0..=4 => events.push(format!("{:x}=0", 0x2ea + i)),
            5 => events.push("2f2=0".into()),
            _ => (),
        }
        if i == 4 {
            events.extend(["2e8=2".into(), "owner".into()]);
        }
    }
    events.extend(["2f0=2".into(), "resume".into()]);
    events
}

fn main() {
    for line in io::stdin().lock().lines() {
        let input: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(input.len(), 8);
        println!("{}", cleanup(input[0] as u8, &input[1..]).join(" "));
    }
}

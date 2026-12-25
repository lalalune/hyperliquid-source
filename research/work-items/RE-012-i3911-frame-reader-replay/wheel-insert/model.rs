pub fn slot(now: u64, tick: u64) -> Option<usize> {
    if tick <= now {
        return None;
    }
    let level = ((tick ^ now).ilog2() / 6).min(5);
    Some((level * 64) as usize + ((tick >> (level * 6)) & 63) as usize)
}

fn main() {
    let mut cases = vec![
        (0, 0),
        (64, 64),
        (65, 64),
        (0, 40002),
        (0, 20005),
        (4096, 4097),
        (u64::MAX - 2, u64::MAX - 1),
    ];
    for bit in 1..64 {
        let edge = 1u64 << bit;
        cases.extend([(0, edge - 1), (0, edge), (edge - 1, edge)]);
    }
    for (now, tick) in cases {
        for hint in [0, tick, tick + 1] {
            let mut masks = [0u64; 6];
            let (deadline, status, index, signal) = match slot(now, tick) {
                Some(i) => {
                    masks[i / 64] = 1 << (i % 64);
                    (tick, 7, i as i32, u8::from(hint == 0 || tick < hint))
                }
                None => (u64::MAX, 0, -1, 0),
            };
            print!("{now} {tick} {hint} {tick} {deadline} 0 {status} {index}");
            for mask in masks {
                print!(" {mask}");
            }
            println!(" {signal}");
        }
    }
}

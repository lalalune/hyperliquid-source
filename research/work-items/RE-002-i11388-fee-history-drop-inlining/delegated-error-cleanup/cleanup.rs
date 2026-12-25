// MIT. Conditional on reaching the common error constructor tail.
fn cleanup(tag: u8, payload: [u64; 3]) -> String {
    let pair = match tag {
        3 | 15 | 21 | 27 | 34 | 36 => return "skip".into(),
        29 | 30 => &payload[..2],
        31 => &payload[1..],
        _ => return "return".into(),
    };
    match pair[0] {
        0 => "return".into(),
        size => format!("release {} {size} 0", pair[1]),
    }
}

fn main() {
    let samples = [0, 1, 1 << 63, u64::MAX];
    for tag in 0..=36 {
        for a in samples {
            for b in samples {
                println!("{}", cleanup(tag, [a, b, 555]));
            }
        }
    }
}

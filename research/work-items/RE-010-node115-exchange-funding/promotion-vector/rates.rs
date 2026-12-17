use std::collections::VecDeque;
#[unsafe(no_mangle)]
pub fn collect_rates(rates: VecDeque<(u64, f64)>) -> Vec<(u64, f64)> {
    rates.into_iter().collect()
}

fn main() {
    for cap in [0, 1, 3, 16, 63, 64, 65, 128] {
        for head in 0..cap.max(1) {
            for n in 0..=cap.min(64) {
                let mut q = VecDeque::with_capacity(cap);
                for _ in 0..head {
                    q.push_back((0, 0.0));
                    q.pop_front();
                }
                for i in 0..n {
                    let key = i as u64 * 2 + 1;
                    let bits = match i % 4 {
                        0 => 0,
                        1 => 1 << 63,
                        2 => 0x7ff8000000000000 | key,
                        _ => (i as f64 / 128.).to_bits(),
                    };
                    q.push_back((key, f64::from_bits(bits)));
                }
                assert_eq!(q.as_slices().1.len(), (head + n).saturating_sub(cap));
                let v = collect_rates(q);
                print!("{cap} {head} {n} {}", v.capacity());
                for (key, value) in v {
                    print!(" {key} {}", value.to_bits());
                }
                println!();
            }
        }
    }
}

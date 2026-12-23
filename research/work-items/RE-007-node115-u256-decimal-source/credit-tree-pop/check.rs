#[allow(dead_code)]
#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::CreditQueue::{Ring, Tree};

fn main() {
    for n in 0..=96 {
        for order in [1, 37, 100] {
            let mut q = Tree(
                (0..101)
                    .map(|i| i * order % 101)
                    .filter(|&i| i < n)
                    .map(|i| {
                        (
                            if i < 48 {
                                -8192 + (318 + i) * 16 + 11
                            } else {
                                (i - 47) * 16 + 4
                            },
                            u64::MAX - i as u64,
                        )
                    })
                    .collect(),
            );
            for _ in 0..n + 2 {
                let (key, value) = q.pop_credit().unwrap_or_default();
                let (kind, len, head) = match &q {
                    Tree(t) => (1, t.len(), 0),
                    Ring(r) => (0, r.len(), r.front().map_or(0, |x| x.0)),
                };
                println!("{key} {value} {kind} {len} {head}");
            }
        }
    }
}

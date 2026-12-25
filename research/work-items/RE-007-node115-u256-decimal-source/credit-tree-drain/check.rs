#[allow(dead_code)]
#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::CreditQueue::{Ring, Tree};

fn main() {
    for mode in [0, 1, 2, 3, 255] {
        for n in 0..=80u32 {
            for scenario in 0..4 {
                let rows = (0..n).map(|i| {
                    let key = 0x8000201au32 + i * 16;
                    let value = match scenario {
                        0 => 0,
                        1 => u64::from(i + 1),
                        2 => u64::MAX,
                        _ => u64::from(i % 2),
                    };
                    (key, value)
                });
                let mut q = Tree(rows.rev().map(|(k, v)| (k as i32, v)).collect());
                for _ in 0..3 {
                    let mut pending = [0, 7, 0, u64::MAX][scenario];
                    let mut carries = 0;
                    let out = q.drain(17, mode, &mut pending, || carries += 1).unwrap();
                    let (asset, total) = out.unwrap_or_default();
                    let (tree, len, front) = match &q {
                        Tree(t) => (
                            1,
                            t.len(),
                            t.first_key_value().map_or(0, |(&k, _)| k as u32),
                        ),
                        Ring(r) => (0, r.len(), r.front().map_or(0, |x| x.0)),
                    };
                    println!("{asset} {total} {pending} {carries} {tree} {len} {front}");
                }
            }
        }
    }
    let mut q = Ring([(0x8000201a, 9); 3].into());
    let mut pending = 7;
    assert_eq!(
        q.drain(17, 2, &mut pending, || panic!()),
        Err(scale::DateOverflow)
    );
    assert_eq!(pending, 7);
    assert!(matches!(q,Ring(r) if r.len()==3));
}

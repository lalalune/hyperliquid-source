#[path = "../../../src/node115-stake-count-gate/flat.rs"]
mod flat;
use flat::FlatRing;

fn main() {
    for cap in 0..=24 {
        let rows: Vec<[u8; 96]> = (0..cap)
            .map(|i| std::array::from_fn(|j| (i * 97 + j) as u8))
            .collect();
        for head in 0..(2 * cap).max(1) {
            for len in 0..=cap {
                let ring = FlatRing {
                    rows: &rows,
                    head,
                    len,
                };
                for key in ring.keys().unwrap() {
                    for byte in key {
                        print!("{byte:02x}");
                    }
                }
                println!();
            }
        }
    }
}

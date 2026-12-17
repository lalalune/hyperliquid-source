use referral::{index::referrer, volume::Allocations};
fn main() {
    for cap in [1usize, 2, 3, 7, 16, 32, 64, 65] {
        for head in 0..cap {
            for n in std::collections::BTreeSet::from([0, 1, cap / 2, cap - 1, cap]) {
                let h: Vec<_> = [cap, 10, head, n]
                    .into_iter()
                    .flat_map(usize::to_le_bytes)
                    .collect();
                let mut buf = vec![255; 104 * cap];
                for j in 0..n {
                    let i = (head + j) % cap * 104;
                    buf[i..i + 19].fill(0);
                    buf[i + 19] = (2 * j + 1) as u8;
                }
                let m = Allocations::from([(10, buf.as_slice())]);
                for q in 0..=2 * n {
                    let mut key = [0; 20];
                    key[19] = q as u8;
                    println!("{:?}", referrer(&h, &m, &key).unwrap());
                }
            }
        }
    }
}

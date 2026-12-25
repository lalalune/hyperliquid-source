use node115_modify_window_admission::transfer::*;
fn key(n: u8, pos: usize) -> Account {
    let mut k = [0; 20];
    k[pos] = n;
    k
}

fn main() {
    for pos in 0..20 {
        let keys = [32, 64, 96, 128, 160, 192, 224].map(|n| key(n, pos));
        let leaves = [0, 2, 4, 6].map(|i| AccountNode {
            keys: &keys[i..=i],
            children: &[],
        });
        let mid = [keys[1], keys[3], keys[5]];
        let tree = AccountNode {
            keys: &mid,
            children: &leaves,
        };
        for tag in [0, (1u64 << 63) - 1, 1 << 63, (1 << 63) + 1, u64::MAX] {
            for root in [None, Some(&tree)] {
                for word in [0, 1 << 40] {
                    for n in (0..=255).step_by(16).chain([255]) {
                        let k = key(n, pos);
                        let mut calls = 0;
                        let mut out = [165; 16];
                        let go = account_allows_transfer(
                            &k,
                            tag,
                            root,
                            |a| {
                                assert_eq!(a, &k);
                                calls += 1;
                                word
                            },
                            &mut out,
                        );
                        println!(
                            "{pos} {tag} {} {word} {n} {} {calls} {:032x}",
                            root.is_some() as u8,
                            go as u8,
                            u128::from_le_bytes(out)
                        );
                    }
                }
            }
        }
    }
}

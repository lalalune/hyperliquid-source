// SPDX-License-Identifier: MIT
fn main() {
    use std::mem::offset_of;
    assert_eq!(offset_of!(State<'_>, jailed), 0x180);
    assert_eq!(offset_of!(State<'_>, retired), 0x1e8);
    let mut leaf = Node {
        parent: 0,
        values: [Retired::default(); 11],
        keys: [[0; 20]; 11],
        parent_index: 0,
        count: 2,
        children: [None; 12],
    };
    leaf.keys[0] = [1; 20];
    leaf.keys[1] = [5; 20];
    let mut cases = 0;
    for n in [0, 1, 2, 4, 5, 11, 12, 63, 64, 65, 201] {
        for retired in [
            Retirements::Tree(Tree { node: Some(&leaf), height: 0, length: 2 }),
            Retirements::Ring(VecDeque::from([([1; 20], Retired::default()), ([5; 20], Retired::default())])),
        ] {
            let mut s = State {
                before: [0; 0xd0],
                profiles: L1Map::Large([([0; 20], Profile {
                    prefix: [0; 60], signer: [2; 20], tail: 0,
                })].into()),
                middle: [0; 0x90],
                jailed: (0..n).map(|i| ([i; 20], ())).collect(),
                after: [0; 0x50],
                retired,
            };
            for _ in 0..2 {
                restore(&mut s);
                let want = [1, 2, 5].into_iter().filter(|&i| i < n).map(|i| [i; 20]);
                assert!(s.jailed.keys().copied().eq(want));
                cases += 1;
            }
        }
    }
    println!("{cases} restore passes with retired tree and ring");
}

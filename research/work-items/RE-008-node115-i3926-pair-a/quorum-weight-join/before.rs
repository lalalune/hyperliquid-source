// SPDX-License-Identifier: MIT
// The probe had no weight input. Reproduce both disagreements with inert storage.
use base::{Address, L1Map};
use vote_quorum_probe::{quorum_28aa050, Share, Sig, Votes, Weights};

fn main() {
    for (keys, expected) in [(vec![0], true), (vec![0, 8, 9, 10], false)] {
        let mut first = L1Map::new();
        for k in &keys {
            let mut key = [0x89; 20];
            key[18..].copy_from_slice(&[0, *k]);
            first.insert(
                Address(key),
                Sig {
                    r: [0; 4],
                    s: [0; 4],
                    v: 0,
                },
            );
        }
        let v = Votes {
            first,
            second: L1Map::new(),
        };
        let got = quorum_28aa050(&v, &Weights([0; 5]), &Share(-0.0), &&Default::default());
        println!("old keys={keys:?} result={got} expected={expected}");
        assert_ne!(got, expected);
    }
}

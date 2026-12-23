use node115_vote_eligibility::{History, KeySet, Snapshot};

fn main() {
    let key = std::array::from_fn(|i| i as u8);
    let rows = KeySet::ring(vec![(key, [1; 20])], 0, 1).unwrap();
    let snap = Snapshot {
        selector: 0,
        history: History::ring(
            vec![(u64::MAX, rows), (0, KeySet::Tree(Default::default()))],
            1,
            2,
        )
        .unwrap(),
    };
    assert!(!snap.eligible(&key));
    for fill in [0xa5, 0x5a] {
        for selector in [1, 0, u64::MAX] {
            let mut out = [fill; 34];
            snap.key_for_address_at(selector, &[1; 20])
                .write_result_prefix(&mut out);
            for byte in out {
                print!("{byte:02x}");
            }
            println!();
        }
    }
    assert!(!snap.eligible(&key));
}

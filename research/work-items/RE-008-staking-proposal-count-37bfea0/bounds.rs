fn main() {
    assert_eq!(std::mem::size_of::<Proposal>(), 128);
    assert_eq!(std::mem::offset_of!(Proposal, proposer), 100);
    assert_eq!(std::mem::size_of::<(Key, Proposal)>(), 160);
    let mut cases = 0;
    let mut wraps = 0;
    for n in [0, 1, 2, 3, 4, 11, 12, 64, 128, 200] {
        for different in 0..20 {
            for hits in [0, 1, 2, 3, 4, n] {
                let mut q = VecDeque::with_capacity(n + 1);
                let mut tree = BTreeMap::new();
                let row = |i: usize| {
                    let key = [i as u8; 32];
                    let mut proposer = [0x35; 20];
                    if i >= hits {
                        proposer[different] ^= 1;
                    }
                    (
                        key,
                        Proposal {
                            prefix: [0; 25],
                            proposer,
                            tail: 0,
                        },
                    )
                };
                for i in 0..=n / 2 {
                    q.push_back(row(i));
                }
                q.drain(..n / 2);
                for i in 0..n {
                    q.push_back(row(i));
                    let (k, v) = row(i);
                    tree.insert(k, v);
                }
                q.pop_front();
                if !q.as_slices().1.is_empty() {
                    wraps += 1;
                }
                for m in [L1Map::Small(q), L1Map::Large(tree)] {
                    let result = count(&m, [0x35; 20]);
                    assert_eq!(result, n.min(hits));
                    assert_eq!(result > 2, n >= 3 && hits >= 3);
                    cases += 1;
                }
            }
        }
    }
    println!("{cases} counts, {wraps} wrapped rings");
}

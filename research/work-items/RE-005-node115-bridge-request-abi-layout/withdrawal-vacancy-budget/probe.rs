use node115_bridge_request_abi::*;
fn key(word: u64) -> WithdrawalKey {
    WithdrawalKey {
        word,
        address: [9; 20],
    }
}
fn main() {
    let voter = [7; 32];
    let mut other = voter;
    other[31] += 1;
    let mut h = WithdrawalHistory::new();
    h.entry(5)
        .or_default()
        .insert(voter, WithdrawalStakes::Tree([([0; 20], 1)].into()));
    for n in [0, 2198, 2199, 2200, 2201] {
        for mode in 0..7 {
            let mut t = WithdrawalTracker::default();
            for i in 0..n + 3 {
                let group = t.0.entry(key(i % 3)).or_default();
                let k = key(i);
                if i < 3 {
                    group.selection = Some(k);
                }
                let entries = [(voter, [0; 9]), (other, [1; 9])];
                group.pairs.insert(
                    k,
                    if i % 2 == 0 {
                        WithdrawalStore::Ring(entries.into())
                    } else {
                        WithdrawalStore::Tree(entries.into())
                    },
                );
            }
            let target = key(99);
            let nested = key(90);
            if mode != 0 {
                let g = t.0.entry(target).or_default();
                g.pairs
                    .insert(key(91), WithdrawalStore::Ring([(other, [1; 9])].into()));
                if mode == 2 || mode == 3 {
                    g.pairs
                        .insert(nested, WithdrawalStore::Ring(Default::default()));
                }
                if mode == 3 {
                    g.selection = Some(nested);
                }
                if mode == 4 {
                    g.selection = Some(key(91));
                }
            }
            let mut req = WithdrawalInputs {
                keys: WithdrawalKeys {
                    outer: target,
                    nested,
                },
                tagged: [7; 33],
                auxiliary: [0xab; 72],
            };
            req.tagged[0] = if mode == 6 { 0 } else { 1 };
            let before = t.pending_votes(&voter);
            let result = t.track(&req, &h, if mode == 5 { 6 } else { 5 });
            let g = t.0.get(&target);
            let row = g.and_then(|g| g.pairs.get(&nested));
            let shape = match row {
                None => 0,
                Some(WithdrawalStore::Ring(r)) if r.is_empty() => 1,
                Some(WithdrawalStore::Ring(r))
                    if r.len() == 1 && r[0] == (voter, [0xabababababababab; 9]) =>
                {
                    2
                }
                _ => panic!(),
            };
            println!(
                "{n} {mode} {before} {result:?} {} {} {shape} {}",
                t.0.len(),
                g.and_then(|g| g.selection).map_or(0, |k| k.word),
                t.pending_votes(&voter)
            );
        }
    }
}

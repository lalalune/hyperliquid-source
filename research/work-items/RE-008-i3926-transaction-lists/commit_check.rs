#[test]
fn complete_commit_frames() {
    let mut total = 0;
    for n in [0, 1, 2, 4] {
        for m in [0, 1, 2, 4] {
            let blocks = (0..n).map(|i| BlockHash(Wide([i % 2; 32]))).collect();
            let txs = (0..m)
                .map(|i| ConsensusTxHash(Wide([11 + i % 2; 32])))
                .collect();
            let entry = Commit(("x\"\\\t\0λ\n", "a", blocks, "b", &txs));
            // Exercise both the inner and timestamped rows. A failed
            // label must leave the sink at exactly the ordinary prefix.
            total += cuts(&entry, &entry.0);
            total += cuts(&(Stamp(now()), &entry), &(Stamp(now()), &entry.0));
        }
    }
    println!("{total} complete commit output limits");
}

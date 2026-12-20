// In the disposable trace replay only. Observe the state before removal and
// the public report afterward. Labels make the values auditable against trace.tsv.
fn project_commit(
    id: &str,
    prior: &HotStuffVoteState,
    report: &CommitReport<()>,
    names: &BTreeMap<[u8; 32], String>,
) {
    use std::fmt::Write as _;
    use std::io::Write as _;
    let named = |value: &[u8; 32]| {
        let mut output = format!("{}=", names[value]);
        for byte in value {
            write!(output, "{byte:02x}").unwrap();
        }
        output
    };
    let save = |kind: &str, cells: Vec<String>| {
        let mut out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("observed.tsv")
            .unwrap();
        writeln!(out, "{id}\t{kind}\t{}", cells.join("\t")).unwrap();
    };
    if let CommitOutcome::Committed(blocks) = &report.outcome {
        let mut sizes = Vec::new();
        let mut items = Vec::new();
        // CommitReport exposes delivery order. The two log vectors are
        // populated during the preceding parent walk, in reverse order.
        for key in blocks.iter().rev() {
            let hashes = &prior.pending_blocks[key].tx_hashes;
            let (mut bytes, mut weight) = (0u64, 0u64);
            for hash in hashes {
                let size = prior
                    .local_tx_sizes
                    .get(hash)
                    .or_else(|| prior.fallback_tx_sizes.get(hash))
                    .unwrap();
                bytes = bytes.saturating_add(*size);
                weight = weight.saturating_add(prior.batch_meta[hash].weight);
                items.push(named(hash));
            }
            sizes.push(format!("{}:{bytes}:{weight}", named(key)));
        }
        assert_eq!(items.len() as u64, report.tx_count);
        save(
            "commit",
            vec![
                blocks.iter().rev().map(named).collect::<Vec<_>>().join(","),
                if items.is_empty() {
                    "-".to_owned()
                } else {
                    items.join(",")
                },
            ],
        );
        save("sizes", sizes);
        if !report.expired.is_empty() {
            save(
                "expired",
                report
                    .expired
                    .iter()
                    .map(|hash| {
                        let (date, secs, nanos) = prior.batch_meta[hash].arrival.unwrap();
                        format!("{}:{date}:{secs}:{nanos}", named(hash))
                    })
                    .collect(),
            );
        }
    }
    if !report.pruned.is_empty() {
        save("prune", report.pruned.iter().map(named).collect());
    }
}

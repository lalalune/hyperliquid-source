// Observe a first call at each checkpoint. The trace has no request book.
fn sizes_at(id: &str, vote: &HotStuffVoteState) {
    use node115_consensus::voting::request::state::RequestBook;
    use std::io::Write as _;
    let stats = vote
        .size_stats_if_due(&RequestBook::new(), &mut None, (0xfd55ea, 777, 0))
        .unwrap()
        .unwrap();
    let items = stats
        .arrivals
        .iter()
        .map(|(key, arrival)| {
            let hash: String = key.iter().map(|b| format!("{b:02x}")).collect();
            format!("{hash}/{}/{}/{}", arrival.0, arrival.1, arrival.2)
        })
        .collect::<Vec<_>>()
        .join(",");
    let mut output = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("observed.tsv")
        .unwrap();
    writeln!(
        output,
        "{id}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        stats.committed_tx_hashes,
        stats.proposable_txs,
        stats.unproposable_txs,
        stats.blocks,
        stats.certified_hashes,
        stats.rpc_requests,
        if items.is_empty() { "-" } else { &items }
    )
    .unwrap();
}

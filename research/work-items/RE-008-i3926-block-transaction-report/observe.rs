// Test-only hook before register_block consumes a pending header.
fn record_keys(id: &str, block: &PendingBlockHeader) {
    use std::io::Write as _;
    fn hex(key: &[u8; 32]) -> String {
        key.iter().map(|b| format!("{b:02x}")).collect()
    }
    let hashes = block
        .tx_hashes
        .iter()
        .map(hex)
        .collect::<Vec<_>>()
        .join(",");
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("observed.tsv")
        .unwrap();
    writeln!(
        out,
        "{id}\t{}\t{}",
        hex(&block.block_hash),
        if hashes.is_empty() { "-" } else { &hashes }
    )
    .unwrap();
}

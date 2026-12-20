// Append this observer only to a temporary copy of the existing integration
// test. It borrows the reports before the original assertions consume them.
fn report_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn report_line(id: &str, event: &str, fields: &str) {
    use std::io::Write;
    let mut stream = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("observed.tsv")
        .unwrap();
    writeln!(stream, "{id}\t{event}\t{fields}").unwrap();
}

fn report_local(id: &str, value: &AddTxOutcome, address: Option<Address>) {
    if let AddTxOutcome::Accepted { tx_hash } = value {
        // The runtime fixture supplies the 20-byte field. The static
        // call records a 20-byte input from RDX without naming its owner.
        let fields = format!("{}\t{}", report_hex(tx_hash), report_hex(&address.unwrap()));
        report_line(id, "local", &fields);
    }
}

fn report_registration(
    id: &str,
    hash: [u8; 32],
    value: &node115_consensus::voting::register::RegisterBlockReport,
) {
    let key = report_hex(&hash);
    let result = match &value.result {
        RegisterBlockResult::Registered { displaced } => {
            if let Some(old) = displaced {
                report_line(id, "eviction", &report_hex(old));
            }
            if !value.unknown_tx_hashes.is_empty() {
                let fields = value
                    .unknown_tx_hashes
                    .iter()
                    .map(|v| report_hex(v))
                    .collect::<Vec<_>>()
                    .join("\t");
                report_line(id, "unknown", &fields);
            }
            let old = displaced
                .as_ref()
                .map(|v| report_hex(v))
                .unwrap_or_else(|| "-".into());
            format!("{key}\tregistered\t{old}")
        }
        RegisterBlockResult::NotNew => format!("{key}\tnot_new"),
        RegisterBlockResult::Stale {
            round,
            committed_round,
        } => {
            format!("{key}\tstale\t{round}\t{committed_round}")
        }
        RegisterBlockResult::RoundConflict { existing } => {
            format!("{key}\tconflict\t{}", report_hex(existing))
        }
    };
    report_line(id, "register", &result);
}

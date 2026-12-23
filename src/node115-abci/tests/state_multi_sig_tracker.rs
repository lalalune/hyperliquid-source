//! Exchange field 35 `multi_sig_tracker` against the outcomes of #115 map
//! reader 0x2fd7260 (`RE-012-i11358-state-file-multi-sig-tracker/records.tsv`):
//! address text, the `authorized_users` name, repeated keys, and maps on both
//! sides of the 64-row switch at `0x3cb9b6a`.

use node115_abci::state::state_trackers::Trackers;

const RECORDS: &str = include_str!(
    "../../../research/work-items/RE-012-i11358-state-file-multi-sig-tracker/records.tsv"
);
/// Every interpreted read, and how many of them #115 accepts.
const ROWS: usize = 276;
const ACCEPTED: usize = 93;

fn hex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// (value, result, detail) rows.
fn rows() -> Vec<(Vec<u8>, String, String)> {
    RECORDS
        .lines()
        .skip(1)
        .map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            assert_eq!(c.len(), 5, "{line}");
            assert_eq!((c[0], c[1]), ("35", "multi_sig_tracker"), "{line}");
            (hex(c[2]), c[3].to_owned(), c[4].to_owned())
        })
        .collect()
}

/// The packet's escaping of characters outside printable ASCII.
fn escape(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            ' '..='~' => c.to_string(),
            c => format!("\\u{{{:x}}}", u32::from(c)),
        })
        .collect()
}

fn outcome(bytes: &[u8]) -> (String, String) {
    let mut trackers = Trackers::default();
    match trackers.set(35, bytes) {
        Ok(used) => {
            assert_eq!((trackers.count(), used), (1, bytes.len()));
            ("ok".to_owned(), trackers.code(35).unwrap())
        }
        Err(e) => {
            assert_eq!(trackers, Trackers::default());
            ("err".to_owned(), escape(&e.to_string()))
        }
    }
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    let mut wrong = Vec::new();
    let mut accepted = 0;
    for (bytes, result, detail) in &rows {
        accepted += usize::from(result == "ok");
        let got = outcome(bytes);
        if got != (result.clone(), detail.clone()) {
            wrong.push(format!(
                "value {}: got {got:?}, #115 {result} {detail}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ));
        }
    }
    assert_eq!((rows.len(), accepted), (ROWS, ACCEPTED));
    assert!(wrong.is_empty(), "{} of {ROWS} differ:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn a_changed_record_is_caught() {
    let (bytes, result, detail) = rows()
        .into_iter()
        .find(|r| r.2.starts_with("map:1:"))
        .unwrap();
    assert_eq!(outcome(&bytes), (result.clone(), detail.clone()));
    assert_ne!(outcome(&bytes), (result, detail.replacen("=", "=1", 1)));
}

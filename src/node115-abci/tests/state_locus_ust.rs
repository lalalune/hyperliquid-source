//! Locus field 4 `ust` against the outcomes of #115 reader 0x30afe30
//! (`RE-012-i11358-state-file-locus-ust/records.tsv`): the pair list, address
//! forms, every row field, repeated addresses and insertion order.

use node115_abci::state::state_ust::Ust;

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-locus-ust/records.tsv");
/// Every interpreted read, and how many of them #115 accepts.
const ROWS: usize = 240;
const ACCEPTED: usize = 98;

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
            assert_eq!((c[0], c[1]), ("4", "ust"), "{line}");
            (hex(c[2]), c[3].to_owned(), c[4].to_owned())
        })
        .collect()
}

fn outcome(bytes: &[u8]) -> (String, String) {
    match Ust::decode(bytes) {
        Ok((ust, used)) => {
            assert_eq!(used, bytes.len());
            ("ok".to_owned(), ust.code())
        }
        Err(e) => ("err".to_owned(), e.to_string()),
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
    assert!(wrong.is_empty(), "{} of {ROWS} differ:\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!((rows.len(), accepted), (ROWS, ACCEPTED));
}

//! Exchange field 58 `msc` against the outcomes of #115 map reader 0x2fd7260
//! (`RE-012-i11358-state-file-misc/records.tsv`).

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, read_state_file};
use node115_abci::state::state_misc::{EXCHANGE_MISC, ExchangeMisc, read_misc};

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-misc/records.tsv");
/// Every interpreted read, and how many of them #115 accepts.
const ROWS: usize = 5460;
const ACCEPTED: usize = 1013;

fn hex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// (index, value, result, detail) rows.
fn rows() -> Vec<(usize, Vec<u8>, String, String)> {
    RECORDS
        .lines()
        .skip(1)
        .map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            assert_eq!(c.len(), 5, "{line}");
            let index = c[0].parse().unwrap();
            assert_eq!(EXCHANGE_FIELDS[index], c[1]);
            (index, hex(c[2]), c[3].to_owned(), c[4].to_owned())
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

fn outcome(index: usize, bytes: &[u8]) -> (String, String) {
    assert_eq!(index, EXCHANGE_MISC);
    match ExchangeMisc::decode(bytes) {
        Ok((value, used)) => {
            let left = match bytes.len() - used {
                0 => String::new(),
                n => format!("+left:{n}"),
            };
            ("ok".to_owned(), value.code() + &left)
        }
        Err(e) => ("err".to_owned(), escape(&e.to_string())),
    }
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    let mut fields: Vec<usize> = rows.iter().map(|r| r.0).collect();
    fields.dedup();
    assert_eq!(fields, [EXCHANGE_MISC]);
    let mut wrong = Vec::new();
    let mut accepted = 0;
    for (index, bytes, result, detail) in &rows {
        accepted += usize::from(result == "ok");
        let got = outcome(*index, bytes);
        if got != (result.clone(), detail.clone()) {
            wrong.push(format!(
                "field {index} value {}: got {got:?}, #115 {result} {detail}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!((rows.len(), accepted), (ROWS, ACCEPTED));
}

#[test]
fn a_changed_record_is_caught() {
    // Control: the comparison is not vacuous. Each mutated expectation differs.
    for (index, bytes, result, detail) in rows().into_iter().step_by(13) {
        let got = outcome(index, &bytes);
        assert_eq!(got, (result.clone(), detail.clone()));
        let flipped = if result == "ok" { "err" } else { "ok" };
        assert_ne!(got, (flipped.to_owned(), detail.clone()));
        assert_ne!(got, (result, format!("{detail}x")));
    }
}

#[test]
fn a_whole_state_file_yields_its_defaults() {
    let state = encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Exchange { slot: 58, .. } => {
                out.extend_from_slice(b"\x92\x90\x92\x93\x90\x90\x91\x92\x05\x06\x01");
            }
            _ => out.push(0),
        }
        Ok::<(), ()>(())
    })
    .unwrap();
    let misc = read_misc(&read_state_file(&state).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(misc.mou.u[2].len(), 1);
    assert_eq!((misc.mtpt, misc.aci.get()), (1_000, 1_000));
    assert_eq!((misc.tde, misc.tce), (false, true));
    assert_eq!(misc.sog.last_bucket, 10_512_000);
}

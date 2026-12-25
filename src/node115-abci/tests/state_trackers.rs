//! Four Exchange trackers against the outcomes of #115 map reader
//! 0x2fd7260 (`RE-012-i11358-state-file-trackers/records.tsv`).

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, read_state_file};
use node115_abci::state::state_records::User;
use node115_abci::state::state_trackers::{EXCHANGE_TRACKERS, Spot, Trackers, read_trackers};

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-trackers/records.tsv");
/// Every interpreted read, and how many of them #115 accepts.
const ROWS: usize = 4134;
const ACCEPTED: usize = 855;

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
    let mut maps = Trackers::default();
    match maps.set(index, bytes) {
        Ok(used) => {
            assert_eq!((maps.count(), used), (1, bytes.len()));
            ("ok".to_owned(), maps.code(index).unwrap())
        }
        Err(e) => {
            assert_eq!(maps, Trackers::default());
            ("err".to_owned(), escape(&e.to_string()))
        }
    }
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    let mut fields: Vec<usize> = rows.iter().map(|r| r.0).collect();
    fields.dedup();
    assert_eq!(fields, EXCHANGE_TRACKERS);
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

fn address(b: u8) -> Vec<u8> {
    [&[0xc4, 20][..], &[b; 20]].concat()
}

fn state_with(threshold: u8) -> Vec<u8> {
    encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Exchange { slot: 22, .. } => {
                // two spots, written out of order; the guard is left out
                out.extend_from_slice(
                    b"\x91\x82\x09\xc0\x07\x82\xa8order_sz\x0b\xa6points\x91\x92\xc0\x03",
                );
            }
            CheckpointField::Exchange { slot: 35, .. } => {
                out.extend_from_slice(b"\x81\xb9user_to_multi_sig_signers\x81");
                out.extend(address(1));
                out.extend_from_slice(&[0x92, 0x92]);
                out.extend(address(3));
                out.extend(address(2));
                out.push(threshold);
            }
            CheckpointField::Exchange { slot: 36, .. } => out.push(0x80),
            CheckpointField::Exchange { slot: 52, .. } => out.push(0x90),
            _ => out.push(0),
        }
        Ok::<(), ()>(())
    })
    .unwrap()
}

#[test]
fn a_whole_state_file_yields_its_trackers() {
    let bytes = state_with(2);
    let trackers = read_trackers(&read_state_file(&bytes).unwrap()).unwrap();
    assert_eq!(trackers.count(), 4);
    let signers = &trackers.multi_sig_tracker.unwrap()[&User([1; 20])];
    assert_eq!(signers.threshold, 2);
    assert_eq!(
        signers.authorized_users.iter().collect::<Vec<_>>(),
        [&User([2; 20]), &User([3; 20])]
    );
    let book = trackers.hyperliquidity.unwrap();
    assert_eq!(book.spot_to_range[&Spot(9)], None);
    let range = book.spot_to_range[&Spot(7)].as_ref().unwrap();
    assert_eq!((range.order_sz.0, range.points[0].p.0.get()), (11, 3));
    // the guard #115 fills in: 3 s buckets at 1971-01-01T00:00:00
    let guard = book.ensure_order_bucket_guard;
    assert_eq!(
        guard.last_bucket * guard.bucket_millis.get(),
        31_536_000_000
    );
    let bytes = state_with(0xff);
    let (field, error) = read_trackers(&read_state_file(&bytes).unwrap()).unwrap_err();
    assert_eq!(
        (field, error.to_string().as_str()),
        ("multi_sig_tracker", "invalid_value:signed:-1")
    );
}

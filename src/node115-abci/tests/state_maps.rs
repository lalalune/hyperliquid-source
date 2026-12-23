//! Five address-keyed Exchange maps against the outcomes of #115 map reader
//! 0x2fd7260 (`RE-012-i11358-state-file-address-maps/records.tsv`).

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, read_state_file};
use node115_abci::state::state_maps::{EXCHANGE_USER_MAPS, StakingLink, UserMaps, read_user_maps};
use node115_abci::state::state_records::{Records, User};

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-address-maps/records.tsv");
/// Every interpreted read, and how many of them #115 accepts.
const ROWS: usize = 3060;
const ACCEPTED: usize = 527;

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
    let mut maps = UserMaps::default();
    match maps.set(index, bytes) {
        Ok(used) => {
            assert_eq!((maps.count(), used), (1, bytes.len()));
            ("ok".to_owned(), maps.code(index).unwrap())
        }
        Err(e) => {
            assert_eq!(maps, UserMaps::default());
            ("err".to_owned(), escape(&e.to_string()))
        }
    }
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    let mut fields: Vec<usize> = rows.iter().map(|r| r.0).collect();
    fields.dedup();
    assert_eq!(fields, EXCHANGE_USER_MAPS);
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

fn state_with(link_variant: u8) -> Vec<u8> {
    encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Exchange { slot: 19, .. } => {
                // written out of order
                out.push(0x82);
                out.extend(address(9));
                out.extend_from_slice(b"\xa3bob");
                out.extend(address(3));
                out.extend_from_slice(b"\xa5alice");
            }
            CheckpointField::Exchange { slot: 21 | 49, .. } => out.push(0x80),
            CheckpointField::Exchange { slot: 34, .. } => {
                out.push(0x81);
                out.extend(address(1));
                out.extend_from_slice(&[0x81, 0xa1, b'g', 7]);
            }
            CheckpointField::Exchange { slot: 40, .. } => {
                out.extend_from_slice(&[0x91, 0x81]);
                out.extend(address(1));
                out.extend_from_slice(&[0x81, link_variant, 0x91]);
                out.extend(address(2));
            }
            _ => out.push(0),
        }
        Ok::<(), ()>(())
    })
    .unwrap()
}

#[test]
fn a_whole_state_file_yields_its_maps() {
    let bytes = state_with(2);
    let maps = read_user_maps(&read_state_file(&bytes).unwrap()).unwrap();
    assert_eq!(maps.count(), 5);
    let names = maps.user_to_display_name.unwrap();
    assert_eq!(
        names.values().map(String::as_str).collect::<Vec<_>>(),
        ["alice", "bob"]
    );
    let evm = &maps.user_to_evm_state.unwrap()[&User([1; 20])];
    assert_eq!((evm.g, evm.t, evm.b), (7, 0, false));
    assert_eq!(
        maps.staking_link_tracker.unwrap()[&User([1; 20])],
        StakingLink::StakingUser {
            trading_user: User([2; 20])
        }
    );
    let bytes = state_with(3);
    let (field, error) = read_user_maps(&read_state_file(&bytes).unwrap()).unwrap_err();
    assert_eq!(
        (field, error.to_string().as_str()),
        ("staking_link_tracker", "invalid_value:unsigned:3")
    );
}

#[test]
fn earlier_fields_share_the_corrected_refusals() {
    // verify.py EARLIER: values the small-records packet does not cover
    for (index, value, want) in [
        (27, "92a2fffe05", "utf8:0:1"),
        (27, "92d9", "eof_data"),
        (27, "92d905", "eof_data:simple"),
        (27, "92de", "eof_data"),
        (27, "92c40101", "invalid_type:bytes"),
        (47, "a2fffe", "utf8:0:1"),
        (47, "d9", "eof_data"),
        (54, "d4ff00", "invalid_value:signed:-1"),
        (54, "d40100", "invalid_type:bytes"),
    ] {
        let error = Records::default().set(index, &hex(value)).unwrap_err();
        assert_eq!(error.to_string(), want, "field {index} value {value}");
    }
}

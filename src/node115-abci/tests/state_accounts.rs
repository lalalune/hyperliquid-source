//! Four Exchange account fields against the outcomes of #115 map reader
//! 0x2fd7260 (`RE-012-i11358-state-file-accounts/records.tsv`).

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_accounts::{Accounts, EXCHANGE_ACCOUNTS, read_accounts};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, read_state_file};
use node115_abci::state::state_guards::GuardError;
use node115_abci::state::state_records::User;

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-accounts/records.tsv");
/// Every interpreted read, and how many of them #115 accepts.
const ROWS: usize = 7921;
const ACCEPTED: usize = 1386;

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
    let mut values = Accounts::default();
    match values.set(index, bytes) {
        Ok(used) => {
            assert_eq!(values.count(), 1);
            let left = match bytes.len() - used {
                0 => String::new(),
                n => format!("+left:{n}"),
            };
            ("ok".to_owned(), values.code(index).unwrap() + &left)
        }
        // #115 does not return here: it panics
        Err(GuardError::NonceInvariant) => ("panic".to_owned(), "nonce invariant".to_owned()),
        Err(e) => {
            assert_eq!(values, Accounts::default());
            ("err".to_owned(), escape(&e.to_string()))
        }
    }
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    let mut fields: Vec<usize> = rows.iter().map(|r| r.0).collect();
    fields.dedup();
    assert_eq!(fields, EXCHANGE_ACCOUNTS);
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

/// A state whose account 1 has the agent 2 with `nonces`, and nothing else.
fn state_with(nonces: &[u8]) -> Vec<u8> {
    encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Exchange { slot: 3, .. } => {
                // the pending removals are left out
                out.push(0x94);
                out.extend_from_slice(&[0x91, 0x92]);
                out.extend(address(1));
                out.extend_from_slice(&[0x92, 0xc0]);
                out.extend(address(2));
                out.push(0x90);
                out.extend_from_slice(&[0x91, 0x92]);
                out.extend(address(2));
                out.extend(address(1));
                out.extend_from_slice(&[0x91, 0x92]);
                out.extend(address(2));
                out.extend_from_slice(nonces);
            }
            CheckpointField::Exchange { slot: 6, .. } => out.extend_from_slice(&[0x92, 0x90, 0x90]),
            CheckpointField::Exchange { slot: 18, .. } => {
                out.extend_from_slice(&[0x93, 0x90, 0x80, 0x90]);
            }
            CheckpointField::Exchange { slot: 48, .. } => {
                out.extend_from_slice(&[0x91, 0x93, 0x80, 0xc0, 0x92, 5, 6]);
            }
            _ => out.push(0),
        }
        Ok::<(), ()>(())
    })
    .unwrap()
}

#[test]
fn a_whole_state_file_yields_its_account_fields() {
    let bytes = state_with(&[0x92, 7, 9]);
    let accounts = read_accounts(&read_state_file(&bytes).unwrap()).unwrap();
    assert_eq!(accounts.count(), 4);
    let agents = accounts.agent_tracker.unwrap();
    let (user, agent) = (User([1; 20]), User([2; 20]));
    assert_eq!(agents.user_to_main_agent.get(&user).unwrap().address, agent);
    assert_eq!(agents.agent_to_user.get(&agent), Some(&user));
    assert_eq!(agents.address_to_nonce_set.get(&agent).unwrap().0, [7, 9]);
    assert_eq!(agents.address_to_nonce_set.get(&user), None);
    assert!(agents.user_to_pending_agent_removals.0.is_empty());
    assert_eq!(accounts.validator_l1_stream_tracker.unwrap().m, None);
    // #115 does not start from such a file; neither value is used here
    let bytes = state_with(&[0x92, 9, 9]);
    assert_eq!(
        read_accounts(&read_state_file(&bytes).unwrap()).unwrap_err(),
        ("agent_tracker", GuardError::NonceInvariant)
    );
}

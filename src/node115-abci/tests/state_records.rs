//! Seven record and address Exchange field values against the outcomes of
//! #115 map reader 0x2fd7260
//! (`RE-012-i11358-state-file-small-records/records.tsv`).

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, read_state_file};
use node115_abci::state::state_gas_auctions::decode_gas_auction;
use node115_abci::state::state_guards::{GuardError, decode_bucket_guard, decode_err_dur_guard};
use node115_abci::state::state_records::{
    Address, BackstopMode, EXCHANGE_RECORDS, Records, User, read_records,
};

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-small-records/records.tsv");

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
    let mut records = Records::default();
    match records.set(index, bytes) {
        Ok(used) => {
            assert_eq!(records.count(), 1);
            let mut code = records.code(index).unwrap();
            if used != bytes.len() {
                code += &format!("+left:{}", bytes.len() - used);
            }
            ("ok".to_owned(), code)
        }
        Err(e) => {
            assert_eq!(records, Records::default());
            ("err".to_owned(), escape(&e.to_string()))
        }
    }
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    let mut fields: Vec<usize> = rows.iter().map(|r| r.0).collect();
    fields.dedup();
    assert_eq!(fields, EXCHANGE_RECORDS);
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

/// Every interpreted read, and how many of them #115 accepts.
const ROWS: usize = 1812;
const ACCEPTED: usize = 455;

#[test]
fn a_changed_record_is_caught() {
    // Control: the comparison is not vacuous. Each mutated expectation differs.
    for (index, bytes, result, detail) in rows().into_iter().step_by(11) {
        let got = outcome(index, &bytes);
        assert_eq!(got, (result.clone(), detail.clone()));
        let flipped = if result == "ok" { "err" } else { "ok" };
        assert_ne!(got, (flipped.to_owned(), detail.clone()));
        assert_ne!(got, (result, format!("{detail}x")));
    }
}

fn state_with(value: &dyn Fn(usize) -> Vec<u8>) -> Vec<u8> {
    encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Exchange { slot, .. } if EXCHANGE_RECORDS.contains(&slot) => {
                out.extend_from_slice(&value(slot))
            }
            _ => out.push(0),
        }
        Ok::<(), ()>(())
    })
    .unwrap()
}

fn written(slot: usize) -> Vec<u8> {
    let text = |b: u8| {
        [
            &[0xd9, 42][..],
            b"0x",
            format!("{b:02x}").repeat(20).as_bytes(),
        ]
        .concat()
    };
    match slot {
        7 => [&[0x92][..], &text(9), &text(3)].concat(),
        27 => vec![0x92, 7, 8],
        42 => vec![0x96, 1, 2, 3, 4, 5, 6],
        44 => vec![0x90],
        47 => vec![0xcd, 0x10, 0x00],
        51 => vec![0x80],
        _ => text(0xab),
    }
}

#[test]
fn a_whole_state_file_yields_its_records() {
    let bytes = state_with(&written);
    let records = read_records(&read_state_file(&bytes).unwrap()).unwrap();
    assert_eq!(records.count(), 7);
    let set = records.allowed_liquidators.as_ref().unwrap();
    assert_eq!(
        set.iter().collect::<Vec<_>>(),
        [&User([3; 20]), &User([9; 20])]
    );
    assert_eq!(records.pvs.unwrap().ptc, 8);
    assert_eq!(records.default_hip3_limits.unwrap().daily_px_range.get(), 5);
    assert!(records.disabled_precompiles.as_ref().unwrap().is_empty());
    assert_eq!(records.initial_usdc_evm_system_balance, Some(4096));
    let hil = records.hil.unwrap();
    assert_eq!(
        (hil.m, hil.half_life, hil.max_slippage, hil.max_n_depositors),
        (BackstopMode::D, None, 0, 1000)
    );
    assert_eq!(records.pmi, Some(Some(User([0xab; 20]))));
}

#[test]
fn a_refused_or_partly_read_value_names_its_field() {
    let with = |slot: usize, value: Vec<u8>| {
        let bytes = state_with(&|s| if s == slot { value.clone() } else { written(s) });
        read_records(&read_state_file(&bytes).unwrap()).map_err(|(n, e)| (n, e.to_string()))
    };
    assert_eq!(
        with(42, vec![0x96, 1, 2, 3, 4, 0, 6]).unwrap_err(),
        ("default_hip3_limits", "invalid_value:unsigned:0".to_owned())
    );
    // 21 address bytes, the last a str: #115 accepts the address after the
    // str marker and goes on inside the str
    let long = [&[0x91, 0xdc, 0, 21][..], &[1; 20], &[0xa1, 0x61]].concat();
    let mut records = Records::default();
    assert_eq!(records.set(44, &long), Ok(long.len() - 1));
    assert_eq!(
        records.disabled_precompiles.unwrap().first(),
        Some(&Address([1; 20]))
    );
    assert_eq!(
        with(44, long).unwrap_err(),
        ("disabled_precompiles", "desync:1".to_owned())
    );
    assert_eq!(GuardError::Desync(1).to_string(), "desync:1");
}

#[test]
fn a_str_that_is_not_utf8_is_refused_as_such_by_the_earlier_records_too() {
    // verify.py check_str_records: fields 4, 11 and 28 on a2fffe
    let bad = [0xa2, 0xff, 0xfe];
    let codes = [
        decode_bucket_guard(&bad).unwrap_err().to_string(),
        decode_err_dur_guard(&bad).unwrap_err().to_string(),
        decode_gas_auction(&bad).unwrap_err().to_string(),
    ];
    assert_eq!(codes, ["utf8:0:1"; 3]);
    assert_eq!(
        decode_bucket_guard(&[0xa2, b'a', b'b'])
            .unwrap_err()
            .to_string(),
        "invalid_type:str"
    );
}

//! Gas auction Exchange field values against the outcomes of #115 map reader
//! 0x2fd7260 interpreted on 523 encodings per field
//! (`RE-012-i11358-state-file-gas-auctions/records.tsv`).

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, read_state_file};
use node115_abci::state::state_gas_auctions::{
    EXCHANGE_GAS_AUCTIONS, decode_gas_auction, gas_auction_code, read_gas_auctions,
};
use node115_abci::state::state_guards::GuardError;

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-gas-auctions/records.tsv");

fn hex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn rows() -> Vec<(usize, String, Vec<u8>, String, String)> {
    RECORDS
        .lines()
        .skip(1)
        .map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            assert_eq!(c.len(), 6, "{line}");
            assert!(c[3] == "0x3083660" || c[3] == "-", "{line}");
            (
                c[0].parse().unwrap(),
                c[1].to_owned(),
                hex(c[2]),
                c[4].to_owned(),
                c[5].to_owned(),
            )
        })
        .collect()
}

fn outcome(bytes: &[u8]) -> (String, String) {
    match decode_gas_auction(bytes) {
        Ok((g, used)) => {
            assert_eq!(used, bytes.len(), "{bytes:02x?} leaves bytes");
            ("ok".to_owned(), gas_auction_code(&g))
        }
        Err(e) => ("err".to_owned(), e.to_string()),
    }
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    assert_eq!(rows.len(), 3 * 523);
    let mut fields: Vec<usize> = rows.iter().map(|r| r.0).collect();
    fields.dedup();
    assert_eq!(fields, EXCHANGE_GAS_AUCTIONS);
    let mut wrong = Vec::new();
    let mut accepted = 0;
    for (index, name, bytes, result, detail) in &rows {
        assert_eq!(EXCHANGE_FIELDS[*index], name);
        accepted += usize::from(result == "ok");
        let got = outcome(bytes);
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
    assert_eq!(accepted, 3 * 154);
}

#[test]
fn a_changed_record_is_caught() {
    // Control: the comparison is not vacuous. Each mutated expectation differs.
    for (_, _, bytes, result, detail) in rows().into_iter().step_by(11) {
        let got = outcome(&bytes);
        assert_eq!(got, (result.clone(), detail.clone()));
        let flipped = if result == "ok" { "err" } else { "ok" };
        assert_ne!(got, (flipped.to_owned(), detail.clone()));
        assert_ne!(got, (result, format!("{detail}x")));
    }
}

const BG: [u8; 5] = [0x92, 0x05, 0xcd, 0x03, 0xe8];

fn named(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = vec![0x80 | entries.len() as u8];
    for (name, value) in entries {
        if name.len() < 32 {
            out.push(0xa0 | name.len() as u8);
        } else {
            out.extend_from_slice(&[0xd9, name.len() as u8]);
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(value);
    }
    out
}

#[test]
fn focused_cases() {
    // array form: [bucket_guard, start, end, token, ratio, min]
    let ok = [&[0x96][..], &BG, &[0x64, 0xc0, 0x03, 0x0a, 0x14]].concat();
    let (g, used) = decode_gas_auction(&ok).unwrap();
    assert_eq!(
        (gas_auction_code(&g), used),
        ("ga:5:1000:100:none:3:10:20".to_owned(), ok.len())
    );
    // map form without end_gas_wei: None; without min_gas: refused
    let ratio = "initial_gas_to_last_auction_gas_ratio";
    let map = named(&[
        ("bucket_guard", &BG),
        ("start_gas_wei", &[0x64]),
        ("token", &[0x03]),
        (ratio, &[0x0a]),
        ("min_gas", &[0x14]),
    ]);
    let (g, _) = decode_gas_auction(&map).unwrap();
    assert_eq!(gas_auction_code(&g), "ga:5:1000:100:none:3:10:20");
    let short = named(&[
        ("bucket_guard", &BG),
        ("start_gas_wei", &[0x64]),
        ("token", &[0x03]),
        (ratio, &[0x0a]),
    ]);
    assert_eq!(
        decode_gas_auction(&short).unwrap_err(),
        GuardError::MissingField("min_gas")
    );
    // a Wei given as a one-element array is its value; a negative one names WeiPriv
    let wrapped = [
        &[0x96][..],
        &BG,
        &[0x91, 0x07, 0x91, 0x08, 0x03, 0x0a, 0x14],
    ]
    .concat();
    let (g, _) = decode_gas_auction(&wrapped).unwrap();
    assert_eq!(gas_auction_code(&g), "ga:5:1000:7:8:3:10:20");
    let neg = [&[0x96][..], &BG, &[0xd0, 0xfe, 0xc0, 0x03, 0x0a, 0x14]].concat();
    assert_eq!(
        decode_gas_auction(&neg).unwrap_err(),
        GuardError::WeiNegative(-2)
    );
    // the ratio is non-zero, the token may be zero
    let zero_ratio = [&[0x96][..], &BG, &[0x64, 0xc0, 0x03, 0x00, 0x14]].concat();
    assert_eq!(
        decode_gas_auction(&zero_ratio).unwrap_err().to_string(),
        "invalid_value:unsigned:0"
    );
    let zero_token = [&[0x96][..], &BG, &[0x64, 0xc0, 0x00, 0x0a, 0x14]].concat();
    assert!(decode_gas_auction(&zero_token).is_ok());
    // nil is None without a reader call
    assert_eq!(decode_gas_auction(&[0xc0]).unwrap(), (None, 1));
}

#[test]
fn a_whole_state_file_yields_its_gas_auctions() {
    let state_with = |value: &dyn Fn(usize) -> Vec<u8>| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Exchange { slot, .. } if EXCHANGE_GAS_AUCTIONS.contains(&slot) => {
                    out.extend_from_slice(&value(slot))
                }
                _ => out.push(0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    let bytes = state_with(&|slot| match slot {
        29 => vec![0xc0],
        _ => [&[0x96][..], &BG, &[0x64, slot as u8, 0x03, 0x0a, 0x14]].concat(),
    });
    let state = read_state_file(&bytes).unwrap();
    let codes: Vec<String> = read_gas_auctions(&state)
        .unwrap()
        .iter()
        .map(|g| gas_auction_code(&g.unwrap()))
        .collect();
    assert_eq!(
        codes,
        [
            "ga:5:1000:100:28:3:10:20",
            "ga:none",
            "ga:5:1000:100:30:3:10:20"
        ]
    );
    // a gas auction written as an integer (the other writers' fixint) is refused, naming the field
    let bad = state_with(&|slot| if slot == 30 { vec![0x05] } else { vec![0xc0] });
    let state = read_state_file(&bad).unwrap();
    let (name, error) = read_gas_auctions(&state).unwrap_err();
    assert_eq!(
        (name, error.to_string()),
        (
            "spot_pair_deploy_gas_auction",
            "invalid_type:unsigned:5".to_owned()
        )
    );
}

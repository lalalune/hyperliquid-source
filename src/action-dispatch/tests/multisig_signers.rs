//! RE-010. Arm 53 reads a JSON string after the shared checks.
use action_dispatch::{
    aliases::{AliasTable, Overrides},
    checks::TradingState,
    multisig_signers::MultiSigSigners,
    selection::{ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult},
};
use std::collections::{BTreeMap, BTreeSet};
use DispatchError::{InvalidReference, Rejected};

fn handle(
    length: u64,
    value: Option<&[u8]>,
    restricted: bool,
) -> Result<Option<MultiSigSigners>, DispatchError> {
    let mut raw = [0; 32];
    raw[..8].copy_from_slice(&0xbbu64.to_le_bytes());
    raw[24..].copy_from_slice(&length.to_le_bytes());
    let fields = [(8, value.unwrap_or_default())];
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([([7; 20], [8; 20])])),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0, 0],
        },
        state: &mut TradingState::default(),
        restricted: &if restricted {
            BTreeSet::from([[8; 20]])
        } else {
            BTreeSet::new()
        },
        selector: &Default::default(),
        accounts: &mut Default::default(),
    };
    let response = gate.handle(
        ActionView {
            strings: if value.is_some() { &fields } else { &[] },
            ..ActionView::inline(&raw)
        },
        [7; 20],
        &HandlerContext::default(),
        |_, _| panic!("token lookup"),
        |call| {
            assert_eq!((call.original, call.effective), ([7; 20], [8; 20]));
            assert_eq!(
                call.action.arguments(),
                Ok(HandlerArgs::Borrowed(&raw[8..]))
            );
            match call.arguments {
                HandlerArgs::ConvertToMultiSigUser(data) => data,
                _ => panic!("wrong exchange argument"),
            }
        },
    )?;
    match response {
        HandlerResult::Forwarded(data) => Ok(data),
        _ => panic!("no exchange call"),
    }
}

#[test]
fn malformed_signers_do_not_reach_the_exchange() {
    for text in ["", "null x", "{}", "true", "[]", "{"] {
        assert_eq!(
            handle(text.len() as u64, Some(text.as_bytes()), false),
            Err(Rejected(0xc2)),
            "{text:?}"
        );
    }
}

fn decode(text: &str) -> Result<Option<MultiSigSigners>, DispatchError> {
    handle(text.len() as u64, Some(text.as_bytes()), false)
}

#[test]
fn admission_then_byte_limit_then_complete_json() {
    assert_eq!(handle(u64::MAX, None, true), Err(Rejected(0x120)));
    assert_eq!(handle(1001, None, false), Err(Rejected(0x158)));
    assert_eq!(handle(1000, None, false), Err(InvalidReference(8)));
    assert_eq!(
        handle(1, Some(&[0xff]), false),
        Err(DispatchError::InvalidText(8))
    );
    let text = format!("{}null\t", " ".repeat(995));
    assert_eq!(decode(&text), Ok(None));
    assert_eq!(decode(&(text + " ")), Err(Rejected(0x158)));
    assert_eq!(decode("\n null\r\t"), Ok(None));
    assert_eq!(decode("null null"), Err(Rejected(0xc2)));
}

#[test]
fn aliases_object_sequence_and_set_deduplication() {
    let list = r#"["0xFfFfFfFfFfFfFfFfFfFfFfFfFfFfFfFfFfFfFfFf","0101010101010101010101010101010101010101","ffffffffffffffffffffffffffffffffffffffff"]"#;
    let expected = Some(MultiSigSigners {
        authorized_users: BTreeSet::from([[1; 20], [0xff; 20]]),
        threshold: 2,
    });
    for spelling in ["au", "authorizedUsers", "authorized_users"] {
        let text = format!(r#"{{"threshold":2,"{spelling}":{list},"extra":{{"ignored":[null]}}}}"#);
        assert_eq!(decode(&text).unwrap(), expected);
    }
    assert_eq!(decode(&format!("[{list},2]")).unwrap(), expected);
    for threshold in [0, u64::MAX] {
        let text = format!(r#"{{"au":[],"threshold":{threshold}}}"#);
        assert_eq!(decode(&text).unwrap().unwrap().threshold, threshold);
    }
}

#[test]
fn duplicate_missing_and_wrong_types_fail_at_the_decoder() {
    for bad in [
        r#"{"au":[],"authorized_users":[],"threshold":1}"#,
        r#"{"au":[],"threshold":0,"threshold":2}"#,
        r#"{"threshold":1}"#,
        r#"{"au":[]}"#,
        r#"{"au":[1],"threshold":1}"#,
        r#"{"au":[],"threshold":"1"}"#,
        r#"{"au":[],"threshold":-1}"#,
        "[[],18446744073709551616]",
        "[[],1.0]",
        "[[],1,null]",
    ] {
        assert_eq!(decode(bad), Err(Rejected(0xc2)), "{bad:?}");
    }
}

#[test]
fn fixed_width_signers_use_unescaped_byte_length_and_zero_fill() {
    let user = format!("0x{}f\\t", "42".repeat(19));
    let text = format!(r#"[["{user}"],1]"#);
    let mut key = [0x42; 20];
    key[19] = 0;
    assert_eq!(
        decode(&text).unwrap().unwrap().authorized_users,
        BTreeSet::from([key])
    );
    for bad in [
        "0".repeat(39),
        "0".repeat(41),
        format!("0X{}", "a".repeat(40)),
        format!("g{}", "0".repeat(39)),
    ] {
        assert_eq!(decode(&format!(r#"[["{bad}"],1]"#)), Err(Rejected(0xc2)));
    }
}

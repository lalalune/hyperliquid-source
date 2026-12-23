//! Test-only predicate inputs and scripted responses. No signature implementation.
use super::*;
use std::cell::RefCell;

struct Expect {
    which: char,
    chain: u8,
    rows: Vec<Signature>,
    digest: blake3::Hash,
    decision: bool,
}
thread_local! {
    static CALLS: RefCell<std::collections::VecDeque<Expect>> = RefCell::default();
}

fn record(which: char, chain: u8, rows: &[Signature], digest: blake3::Hash) -> bool {
    let next = CALLS.with_borrow_mut(|calls| calls.pop_front().expect("extra call"));
    assert_eq!(which, next.which);
    assert_eq!(chain, next.chain);
    assert_eq!(rows, &next.rows);
    assert_eq!(digest, next.digest);
    next.decision
}

pub(super) fn check_a(chain: u8, rows: &[Signature], digest: blake3::Hash) -> bool {
    record('a', chain, rows, digest)
}

pub(super) fn check_b(chain: u8, rows: &[Signature], digest: blake3::Hash) -> bool {
    record('b', chain, rows, digest)
}

fn run(
    json: &str,
    chain: u8,
    index: Option<u64>,
    decisions: &[bool],
) -> Result<Indexed<NodeMetadata>> {
    let input = Upload {
        hvs: serde_json::from_str(json).unwrap(),
        a: vec![[3; 9]],
        b: vec![[5; 9], [7; 9]],
    };
    for ((which, rows), &decision) in [('a', &input.a), ('b', &input.b)]
        .into_iter()
        .zip(decisions)
    {
        CALLS.with_borrow_mut(|calls| {
            calls.push_back(Expect {
                which,
                chain,
                rows: rows.clone(),
                digest: blake3::hash(json.as_bytes()),
                decision,
            })
        });
    }
    let result = resolve::<NodeMetadata>(&input, chain, index);
    CALLS.with_borrow(|calls| assert!(calls.is_empty(), "missing call"));
    assert_eq!(serde_json::to_string(&input.hvs).unwrap(), json);
    result
}

fn metadata(index: u64, hv: u64) -> String {
    // Deliberately non-alphabetic order for both records.
    format!(
        r#"{{"hyperliquid_index":{index},"c":{{"NodeMetadata":{{"hv":{hv},"bh":"0x{}"}}}}}}"#,
        "ab".repeat(32)
    )
}

#[test]
fn guard_order_and_exit() {
    // Invalid metadata would also fail decoding. The selected error establishes order.
    assert_eq!(
        run("null", 0, Some(1), &[false]).err().unwrap().to_string(),
        "invalid signatures (a)"
    );
    assert_eq!(
        run("[]", 255, None, &[true, false])
            .err()
            .unwrap()
            .to_string(),
        "invalid signatures (b)"
    );
}

#[test]
fn ordered_bytes_and_version_handoff() {
    for (index, hv) in [(0, u64::MAX), (u64::MAX, 0)] {
        let text = metadata(index, hv);
        for expected in [None, Some(index)] {
            let doc = run(&text, 17, expected, &[true, true]).unwrap();
            assert_eq!(
                (doc.hyperliquid_index, doc.m.hv, doc.m.bh.0),
                (index, hv, [0xab; 32])
            );
        }
    }
}

#[test]
fn mismatches_use_actual_then_expected() {
    for (actual, expected) in [(0, u64::MAX), (u64::MAX, 0)] {
        let e = run(&metadata(actual, 7), 12, Some(expected), &[true, true])
            .err()
            .unwrap();
        assert_eq!(
            e.to_string(),
            format!("invalid index: {actual} != {expected}")
        );
    }
}

#[test]
fn metadata_must_decode_before_index_check() {
    let visor = format!(
        r#"{{"hyperliquid_index":5,"c":{{"VisorMetadata":{{"h":"0x{}"}}}}}}"#,
        "22".repeat(32)
    );
    let e = run(&visor, 4, Some(6), &[true, true]).err().unwrap();
    assert_eq!(e.to_string(), "invalid content");
    for text in ["null", "false", "0", r#""""#, "[]", "{}"] {
        let err = run(text, 12, None, &[true, true]).err().unwrap();
        assert!(err.is::<serde_json::Error>());
    }
}

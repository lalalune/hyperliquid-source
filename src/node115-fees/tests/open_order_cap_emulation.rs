//! RE-004 #3913: the Rust open-order cap against the node #115 caps interpreted by
//! `research/work-items/RE-004-node115-open-order-cap-emulation-115/verify.py`.
//!
//! `cases.tsv` holds, for 0x5495210, 0x5495680 and 0x2a82220, the state each case builds (count row,
//! actor kind, per-venue perp rows, spot row), the head word the target returns when interpreted from
//! its entry to its return, and the number of overflow reports it raised. All three bodies must agree
//! with `check_open_order_cap` (limit `1000 + min(scaled / 500_000_000, 4000)`, flat 10_000 for the
//! eight predicate addresses, and the actor-kind exemptions) on every case.

use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::vlm::{
    OPEN_ORDER_PASS_HEAD, OPEN_ORDER_REJECT_HEAD, OpenOrderDecision, OpenOrderDescriptor, RawVlm,
    ScaledVlm, UserVolumeTotals, check_open_order_cap,
};

const CASES: &str = include_str!(
    "../../../research/work-items/RE-004-node115-open-order-cap-emulation-115/cases.tsv"
);

fn row(text: &str) -> Option<UserVolumeTotals> {
    if text == "-" {
        return None;
    }
    let (scaled, raw) = text.split_once(':').unwrap();
    Some(UserVolumeTotals {
        raw: RawVlm(raw.parse().unwrap()),
        scaled: ScaledVlm(scaled.parse().unwrap()),
    })
}

#[test]
fn caps_match_the_interpreted_target_bodies() {
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    let mut heads = [0usize; 2];
    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 13, "{line}");
        let (entry, label) = (f[1], f[2]);
        let user: [u8; 20] = hex_user(f[3]);
        let count: u64 = if f[4] == "-" { 0 } else { f[4].parse().unwrap() };
        let (a, b): (u8, u8) = (f[6].parse().unwrap(), f[7].parse().unwrap());
        let descriptor = match f[5] {
            "one" => OpenOrderDescriptor::KindOne {
                bypass_cap: a != 0,
                force_reject: b != 0,
            },
            "two" => OpenOrderDescriptor::KindTwo,
            "other" => OpenOrderDescriptor::Other {
                flag_31: a != 0,
                tag_19: b,
            },
            kind => panic!("kind {kind}"),
        };
        let perps: Vec<UserVolumeTotals> = if f[8] == "none" {
            Vec::new()
        } else {
            f[8].split(';').map(|r| row(r).unwrap_or_default()).collect()
        };
        let spot = row(f[9]).unwrap_or_default();
        let head = u64::from_str_radix(f[10], 16).unwrap();
        let events: usize = f[11].parse().unwrap();

        let mut sink = RecordingOverflowSink::default();
        let decision = check_open_order_cap(&user, count, descriptor, &perps, spot, &mut sink);
        assert_eq!(decision.raw_head(), head, "{entry} {label}");
        assert_eq!(sink.events.len(), events, "{entry} {label}: overflow reports");
        heads[(decision == OpenOrderDecision::Reject) as usize] += 1;
        *seen.entry(entry.to_string()).or_default() += 1;
    }
    assert_eq!(
        seen.iter().map(|(k, v)| (k.as_str(), *v)).collect::<Vec<_>>(),
        [("2a82220", 46), ("5495210", 46), ("5495680", 46)]
    );
    assert_eq!(heads, [54, 84]);
    assert_eq!(OPEN_ORDER_PASS_HEAD, 0x8000_0000_0000_001b);
    assert_eq!(OPEN_ORDER_REJECT_HEAD, 0x8000_0000_0000_0018);
}

fn hex_user(text: &str) -> [u8; 20] {
    let mut out = [0u8; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

//! RE-004 #3913: `node115_fees::approve_builder_fee_capped` against node #115
//! `approve_builder_fee` (`0x3c1a510`) as interpreted by
//! `research/work-items/RE-004-node115-approve-builder-fee-emulation-115/verify.py`.
//!
//! All 125 interpreted raw-`u64` cases are replayed bit-for-bit in
//! `src/node115-builder-approval/tests/emulation.rs`. Here we replay the same `cases.tsv`
//! against `BuilderFeeRegistry` + `approve_builder_fee_capped`:
//! - For all 121 cases with raw `u64` fee `<= 10_000` (mapped injectively as `raw * 1e-6` in
//!   `[0.0, 0.01]`), `approve_builder_fee_capped` matches `0x3c1a510` on exact status (`0x1a2` vs
//!   `0x13c`), `count > 10` refusal including replacements, zero-fee bypass, and final approval map.
//! - For the 4 raw `u64` boundary cases (`> 10_000`: `0x8000_0000_0000_0000`, `0x7ff8_0000_0000_0000`,
//!   `u64::MAX`), `approve_builder_fee_capped` returns `TooManyBuildersApproved` (`0x13c`) above 10
//!   approvals and `ExceedsProtocolMax` below 10 approvals.

use std::collections::BTreeMap;

use node115_fees::lifecycle::{
    ERR_TOO_MANY_BUILDERS, FeeLifecycleError, approve_builder_fee_capped,
};
use node115_fees::tiers::{BuilderFeeError, BuilderFeeRegistry};

const CASES: &str = include_str!(
    "../../../research/work-items/RE-004-node115-approve-builder-fee-emulation-115/cases.tsv"
);

fn parse_key(hex: &str) -> [u8; 20] {
    let mut out = [0u8; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn parse_rows(text: &str) -> BTreeMap<[u8; 20], u64> {
    if text == "none" {
        return BTreeMap::new();
    }
    text.split(';')
        .map(|row| {
            let (k, fee) = row.split_once(':').unwrap();
            (parse_key(k), u64::from_str_radix(fee, 16).unwrap())
        })
        .collect()
}

#[test]
fn approve_builder_fee_capped_matches_interpreted_0x3c1a510_cases() {
    let user = [0x77u8; 20];
    let mut total = 0usize;
    let mut replayed_exact = 0usize;
    let mut over_protocol_max = 0usize;
    let mut refused = 0usize;

    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        let label = f[1];
        let before = parse_rows(f[3]);
        let builder = parse_key(f[4]);
        let raw_fee = u64::from_str_radix(f[5], 16).unwrap();
        let expected_status = u16::from_str_radix(f[6], 16).unwrap();
        let after = parse_rows(f[7]);

        let mut registry = BuilderFeeRegistry::default();
        for (&b, &raw) in &before {
            registry
                .approve(user, b, (raw as f64) * 1e-6)
                .unwrap_or_else(|e| panic!("{label}: setup {e:?}"));
        }

        let res = approve_builder_fee_capped(&mut registry, user, builder, (raw_fee as f64) * 1e-6);
        if raw_fee <= 10_000 {
            let status = match res {
                Ok(()) => 0x1a2,
                Err(err) => err.status_word().expect("status word"),
            };
            assert_eq!(status, expected_status, "{label}");
            if status == ERR_TOO_MANY_BUILDERS {
                refused += 1;
            }
            let got: BTreeMap<[u8; 20], u64> = registry
                .approvals
                .iter()
                .map(|(&(u, b), &rate)| {
                    assert_eq!(u, user, "{label}");
                    (b, (rate * 1e6).round() as u64)
                })
                .collect();
            assert_eq!(got, after, "{label}");
            replayed_exact += 1;
        } else {
            if expected_status == ERR_TOO_MANY_BUILDERS {
                assert_eq!(res, Err(FeeLifecycleError::TooManyBuildersApproved), "{label}");
                refused += 1;
            } else {
                assert_eq!(
                    res,
                    Err(FeeLifecycleError::BuilderFee(
                        BuilderFeeError::ExceedsProtocolMax
                    )),
                    "{label}"
                );
            }
            over_protocol_max += 1;
        }
        total += 1;
    }

    assert_eq!(total, 125);
    assert_eq!(replayed_exact, 121);
    assert_eq!(over_protocol_max, 4);
    assert_eq!(refused, 17);
}

// SPDX-License-Identifier: MIT
//! RE-010 #3912. Join 0x36abb10 to the action-wire body parser through 0x38d8420.
use super::{SignedActionBundle, SignedBody};
use action_wire::user::BodyError;
use node_runtime::peer_sync::BundleDecodeError;
use node115_consensus::nested_certificate::recover::Secp256k1;
use std::cell::Cell;

const CASES: &str =
    include_str!("../../../../research/work-items/RE-010-i3912-bundle-errors-115/cases.tsv");

struct Curve {
    valid: bool,
    called: Cell<bool>,
}

impl Secp256k1 for Curve {
    fn recover(&self, _: &[u8; 32], _: &[u8; 32], _: u8, _: &[u8; 32]) -> Option<[u8; 64]> {
        assert!(!self.called.replace(true));
        self.valid.then_some([3; 64])
    }
}

fn decode(kind: u8, bytes: &[u8]) -> Result<Vec<u8>, BodyError> {
    SignedBody::decode_form(kind, bytes, true)?
        .named()
        .ok_or(BodyError::MessagePack)
}

#[test]
fn bundle_and_inner_error_precedence() {
    let mut count = 0;
    for line in CASES.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let [name, valid, hex, tag, detail, phase, expected] = fields[..] else {
            panic!("{line}")
        };
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let curve = Curve {
            valid: valid == "1",
            called: Cell::new(false),
        };
        let result = SignedActionBundle::try_decode(&bytes, &curve, decode);
        assert_eq!(curve.called.get(), phase != "0", "{name}");
        curve.called.set(false);
        let old = SignedActionBundle::decode(&bytes, &curve, |kind, body| decode(kind, body).ok());
        assert_eq!(old.is_some(), result.is_ok(), "{name}");
        let (status, bad, rows) = match result {
            Ok(bundle) => {
                assert_eq!(bundle.broadcaster_nonce, 0x0001020304050607);
                let mut rows = Vec::new();
                for row in bundle.signed_actions {
                    let named: String = row.action.iter().map(|b| format!("{b:02x}")).collect();
                    let sig = row.signature_le();
                    assert!(sig[..32].iter().copied().eq((0..32).rev()));
                    assert!(sig[32..64].iter().copied().eq((32..64).rev()));
                    assert_eq!(sig[64], 27);
                    let vault = row.vault_address().map_or_else(
                        || "-".into(),
                        |v| v.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    );
                    let expiry = row
                        .expires_after
                        .map_or_else(|| "-".into(), |t| t.to_string());
                    rows.push(format!(
                        "{}/{vault}/{}/{expiry}/{named}",
                        row.nonce,
                        u8::from(row.is_frontend)
                    ));
                }
                (0x1a2, None, rows)
            }
            Err(err) => {
                use BundleDecodeError::*;
                let bad = match err {
                    VaultFlag(v) | FrontendFlag(v) | ExpiryFlag(v) | Selector(v) => Some(v),
                    _ => None,
                };
                (err.tag(BodyError::tag), bad, vec![])
            }
        };
        assert_eq!(format!("{status:#x}"), tag, "{name}");
        assert_eq!(bad.map_or(-1, i32::from).to_string(), detail, "{name}");
        let rows = if rows.is_empty() {
            "-".into()
        } else {
            rows.join(",")
        };
        assert_eq!(rows, expected, "{name}");
        count += 1;
    }
    assert_eq!(count, 113);
}

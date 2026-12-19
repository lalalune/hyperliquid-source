//! Replays the node #115 deploy adapter `0x29467e0` on the RegisterAsset
//! variants (packet `research/work-items/RE-007-i3920-register-asset-adapter`).
//! Each oracle row ran the adapter, the account lookup `0x2a8a770`, the
//! dispatcher `0x2c47660`, the handler `0x2c46270` and their callees from the
//! pinned binary in the offline interpreter.
//!
//! Checked here: `RegisterAssetVariant` maps the value's variant byte to the
//! image tag the dispatcher received; `adapt_register_asset` refuses with
//! 0x185 exactly the gate rows the adapter refused (a signer missing from the
//! account map reads the fallback record byte 0); every row that passed the
//! gate ended as the round 11 dispatcher row of the same image (the harness
//! compared them; the column must say so), and its record flag is
//! `RegisterAssetVariant::record_flag`; the schema clone has capacity =
//! length.

use dex_registry::registry::{
    adapt_register_asset, RegisterAssetVariant, DEPLOY_ACCOUNT_FALLBACK_RECORD_BYTE,
    DEPLOY_ACCOUNT_GATE_STATUS,
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-register-asset-adapter/adapter.tsv");

#[test]
fn register_asset_adapter_matches_node115() {
    let (main, schema) = ORACLE.split_once("\n\n").unwrap();
    let mut lines = main.lines();
    let head: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let col = |name: &str| head.iter().position(|h| *h == name).unwrap();
    let (mut both, mut gate_pass, mut gate_refused, mut flags) = (0, 0, 0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), head.len());
        let label = f[col("label")];
        let raw: u8 = f[col("raw")].parse().unwrap();
        let variant = RegisterAssetVariant::from_value_tag(raw).unwrap();
        let (record, b8, b9) = match label.rsplit_once("/gate-") {
            None => (DEPLOY_ACCOUNT_FALLBACK_RECORD_BYTE, 0, 0),
            Some((_, g)) => {
                let (own, g) = match g.strip_prefix("other-key-") {
                    Some(rest) => (false, rest),
                    None => (true, g),
                };
                let v: Vec<u8> = g.split('-').map(|x| x.parse().unwrap()).collect();
                let record = if own {
                    v[0]
                } else {
                    DEPLOY_ACCOUNT_FALLBACK_RECORD_BYTE
                };
                (record, v[1], v[2])
            }
        };
        let result = f[col("result")];
        match adapt_register_asset(variant, record, b8, b9) {
            Err(status) => {
                gate_refused += 1;
                assert_eq!(result, format!("0xf:{status:#x}"), "{label}");
                assert_eq!(f[col("not_copied")], "no-call", "{label}");
                assert_eq!(f[col("effect")], "same", "{label}");
                continue;
            }
            Ok(tag) => {
                assert_eq!(tag, raw, "{label}");
                assert_ne!(
                    result,
                    format!("0xf:{DEPLOY_ACCOUNT_GATE_STATUS:#x}"),
                    "{label}"
                );
            }
        }
        if f[col("fill")] == "both" {
            both += 1;
            assert_eq!(f[col("dispatch")], "same", "{label}");
        } else {
            gate_pass += 1;
            assert!(f[col("dispatch")].starts_with("same:"), "{label}");
        }
        if f[col("handler")] != "-" {
            let byte: u8 = f[col("b74")].parse().unwrap();
            assert_eq!(
                f[col("handler")],
                format!("iso={}", variant.record_flag(byte)),
                "{label}"
            );
            if f[col("record")] != "-" {
                flags += 1;
                let fields: Vec<&str> = f[col("record")].split('/').collect();
                assert_eq!(fields[2], variant.record_flag(byte).to_string(), "{label}");
            }
        }
    }
    assert_eq!((both, gate_pass, gate_refused, flags), (35, 12, 6, 30));

    let mut lines = schema.lines();
    let head: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let col = |name: &str| head.iter().position(|h| *h == name).unwrap();
    let mut n = 0;
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        let full = f[col("full_name")].replace('-', "");
        assert_eq!(f[col("image_cap")], full.len().to_string());
        assert_ne!(f[col("value_cap")], f[col("image_cap")]);
        assert_eq!(f[col("fresh")], "yes");
        n += 1;
    }
    assert_eq!(n, 4);
    assert_eq!(RegisterAssetVariant::from_value_tag(2), None);
}

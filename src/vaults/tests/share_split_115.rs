//! Replays rows interpreted from node #115's `Vault::share_split_settlement` (`0x44af2f0..0x44b04b6`)
//! (RE-001-node115-vaults-behavior-vectors).

use std::collections::BTreeMap;
use vaults::split::{execute_vault_split, SplitEntry, SplitOutcome, SplitRequest, SplitState};
use vaults::Address;

fn hex_u64(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

fn hex_addr(text: &str) -> Address {
    assert_eq!(text.len(), 40, "bad addr {text}");
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn share_split_matches_interpreted_binary_rows() {
    let mut checked = 0usize;
    let mut ok_count = 0usize;
    let mut none_count = 0usize;
    let mut err_count = 0usize;
    let mut panic_neg_count = 0usize;
    let mut panic_missing_count = 0usize;

    for row in include_str!("share_split_115.tsv").lines().skip(1) {
        let f: Vec<&str> = row.split('\t').collect();
        let vault_tag: u64 = f[0].parse().unwrap();
        let vault = hex_addr(f[1]);
        let leader = hex_addr(f[2]);
        let depositor = hex_addr(f[3]);
        let child_vaults: Vec<Address> = if f[4] == "-" {
            Vec::new()
        } else {
            f[4].split(',').map(hex_addr).collect()
        };
        let ratio = f64::from_bits(hex_u64(f[5]));
        let commission_rate = f64::from_bits(hex_u64(f[6]));
        let limit: i64 = f[7].parse().unwrap();
        let first_balance: i64 = f[8].parse().unwrap();
        let second_balance: i64 = f[9].parse().unwrap();
        let counter: i64 = f[10].parse().unwrap();

        let mut entries = BTreeMap::new();
        if f[11] != "-" {
            for item in f[11].split(';') {
                let p: Vec<&str> = item.split(':').collect();
                entries.insert(
                    hex_addr(p[0]),
                    SplitEntry {
                        share_fraction: f64::from_bits(hex_u64(p[1])),
                        basis_units: p[2].parse().unwrap(),
                        net_slot: p[3].parse().unwrap(),
                    },
                );
            }
        }

        let default_amount: i64 = f[12].parse().unwrap();
        let mut amounts = BTreeMap::new();
        if f[13] != "-" {
            for item in f[13].split(';') {
                let p: Vec<&str> = item.split(':').collect();
                amounts.insert(hex_addr(p[0]), p[1].parse::<i64>().unwrap());
            }
        }

        let effect = f[14];
        let want_outcome = f[15];
        let want_counter: i64 = f[16].parse().unwrap();
        let want_items = f[17];

        let req = SplitRequest {
            vault_tag,
            vault,
            leader,
            depositor,
            child_vaults,
            ratio,
            commission_rate,
            limit,
            first_balance,
            second_balance,
        };
        let mut state = SplitState { counter, entries };

        let outcome = execute_vault_split(
            &req,
            &mut state,
            |addr| *amounts.get(&addr).unwrap_or(&default_amount),
            |st, key, _neg_delta, _total| {
                if effect == "drop" {
                    st.entries.clear();
                } else if let Some(rest) = effect.strip_prefix("rewrite:") {
                    let p: Vec<&str> = rest.split(':').collect();
                    if let Some(entry) = st.entries.get_mut(&key) {
                        entry.basis_units = p[0].parse().unwrap();
                        entry.net_slot = p[1].parse().unwrap();
                    }
                }
            },
        );

        assert_eq!(state.counter, want_counter, "{row}");
        let got_items: String = if state.entries.is_empty() {
            "-".to_string()
        } else {
            state
                .entries
                .values()
                .map(|e| format!("{}:{}", e.basis_units, e.net_slot))
                .collect::<Vec<_>>()
                .join(";")
        };
        assert_eq!(got_items, want_items, "{row}");

        match (want_outcome, outcome) {
            ("none", SplitOutcome::None) => none_count += 1,
            ("error", SplitOutcome::InsufficientLiquidBalance) => err_count += 1,
            ("panic_neg", SplitOutcome::NegativeUnitsPanic) => panic_neg_count += 1,
            ("panic_missing", SplitOutcome::MissingAfterApplyPanic) => panic_missing_count += 1,
            ("ok", SplitOutcome::Settled(r)) => {
                assert_eq!(r.limit_usd.to_bits(), hex_u64(f[18]), "{row}");
                assert_eq!(r.leader_commission_usd.to_bits(), hex_u64(f[19]), "{row}");
                assert_eq!(r.closing_gap_usd.to_bits(), hex_u64(f[20]), "{row}");
                assert_eq!(r.basis_units_usd.to_bits(), hex_u64(f[21]), "{row}");
                assert_eq!(r.depositor_keep_usd.to_bits(), hex_u64(f[22]), "{row}");
                assert_eq!(r.depositor_keep_raw, f[23].parse::<i64>().unwrap(), "{row}");
                let want_has_leader = f[24] == "1";
                assert_eq!(r.leader_recipient.is_some(), want_has_leader, "{row}");
                if want_has_leader {
                    assert_eq!(r.leader_recipient, Some(leader), "{row}");
                }
                assert_eq!(r.leader_payout_raw, f[25].parse::<i64>().unwrap(), "{row}");
                assert_eq!(r.debit_spend, f[26].parse::<i64>().unwrap(), "{row}");
                assert_eq!(r.apply_negative_delta, f[27].parse::<i64>().unwrap(), "{row}");
                assert_eq!(r.vault, vault, "{row}");
                assert_eq!(r.depositor, depositor, "{row}");
                ok_count += 1;
            }
            (w, g) => panic!("outcome mismatch for {row}: want {w}, got {g:?}"),
        }
        checked += 1;
    }

    assert_eq!(checked, 226);
    assert!(ok_count >= 90, "ok_count={ok_count}");
    assert!(none_count >= 100, "none_count={none_count}");
    assert!(err_count >= 5, "err_count={err_count}");
    assert!(panic_neg_count >= 4, "panic_neg_count={panic_neg_count}");
    assert!(panic_missing_count >= 4, "panic_missing_count={panic_missing_count}");
}

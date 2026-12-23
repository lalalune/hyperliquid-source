//! Node #115 binary-grounded differential replay for `Vault::deposit_move_core` (`0x44ae810..0x44af2e1`).
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Rows in `deposit_move_core_115.tsv` are generated offline by interpreting the authenticated
//! `.eh_frame` FDE `0x44ae810..0x44af2e1` (plus real callees `0x45578e0`, `0x421a3c0`,
//! `0x421a520`, `0x14ca350`) with `tools/x86_115.py` via
//! `research/work-items/RE-001-node115-vaults-behavior-gates/verify.py`.

use std::collections::BTreeMap;

use vaults::deposit::{
    vault_move_core, DepositorRecord, MoveOutcome, MoveOverflow, MoveRequest, MoveState,
};
use vaults::Address;

const ROWS: &str = include_str!("deposit_move_core_115.tsv");

fn parse_addr(hex: &str) -> Address {
    assert_eq!(hex.len(), 40, "expected 40-char hex address, got {hex}");
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex byte");
    }
    out
}

fn parse_bytes12(hex: &str) -> [u8; 12] {
    assert_eq!(hex.len(), 24, "expected 24-char hex bytes12, got {hex}");
    let mut out = [0u8; 12];
    for i in 0..12 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex byte");
    }
    out
}

fn parse_hex_u64(s: &str) -> u64 {
    let stripped = s.strip_prefix("0x").expect("0x prefix");
    u64::from_str_radix(stripped, 16).expect("hex u64")
}

fn parse_hex_u16(s: &str) -> u16 {
    let stripped = s.strip_prefix("0x").expect("0x prefix");
    u16::from_str_radix(stripped, 16).expect("hex u16")
}

fn parse_overflows(s: &str) -> Vec<MoveOverflow> {
    if s == "-" {
        return Vec::new();
    }
    s.split(',')
        .map(|tok| match tok {
            "vault-sum" => MoveOverflow::VaultSum,
            "leader-total" => MoveOverflow::LeaderTotal,
            "balance-sub" => MoveOverflow::BalanceSub,
            "balance-add" => MoveOverflow::BalanceAdd,
            "entry-u64" => MoveOverflow::EntryU64,
            "entry-i64" => MoveOverflow::EntryI64,
            other => panic!("unknown overflow tag: {other}"),
        })
        .collect()
}

#[test]
fn deposit_move_core_replays_node115_tsv_bit_for_bit() {
    let mut lines = ROWS.lines();
    let header = lines.next().expect("header");
    assert!(header.starts_with("case\traw_mode\tpolicy_byte\t"));

    let mut count = 0usize;
    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    let mut panic_count = 0usize;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 26, "column count mismatch on line: {line}");

        let name = cols[0];
        let raw_mode: u64 = cols[1].parse().expect("raw_mode");
        let policy_byte: u8 = cols[2].parse().expect("policy_byte");
        let bypass_leader_check = (cols[3].parse::<u64>().expect("bypass") & 0xFF) != 0;
        let _store = cols[4];
        let vault = parse_addr(cols[5]);
        let leader = parse_addr(cols[6]);
        let depositor = parse_addr(cols[7]);
        let amount: i64 = cols[8].parse().expect("amount");
        let depositor_available: u64 = cols[9].parse().expect("available");
        let global_balance: i64 = cols[10].parse().expect("global_balance");
        let timestamp_aux = parse_bytes12(cols[11]);

        let mut equities: BTreeMap<Address, i64> = BTreeMap::new();
        let vault_own_equity: i64 = cols[13].parse().expect("vault_own_equity");
        equities.insert(vault, vault_own_equity);

        let mut child_vaults = Vec::new();
        if cols[12] != "-" {
            for item in cols[12].split(',') {
                let (k_hex, eq_str) = item.split_once('=').expect("child k=eq");
                let addr = parse_addr(k_hex);
                let eq: i64 = eq_str.parse().expect("child equity");
                child_vaults.push(addr);
                equities.insert(addr, eq);
            }
        }

        let mut entries: BTreeMap<Address, DepositorRecord> = BTreeMap::new();
        if cols[14] != "-" {
            for item in cols[14].split(',') {
                let parts: Vec<&str> = item.split(':').collect();
                assert_eq!(parts.len(), 6, "entry: {item}");
                let addr = parse_addr(parts[0]);
                entries.insert(
                    addr,
                    DepositorRecord {
                        weight: f64::from_bits(parse_hex_u64(parts[1])),
                        deposited_u64: parts[2].parse().expect("deposited_u64"),
                        net_i64: parts[3].parse().expect("net_i64"),
                        mid: parse_bytes12(parts[4]),
                        timestamp_aux: parse_bytes12(parts[5]),
                    },
                );
            }
        }

        let req = MoveRequest {
            depositor,
            leader,
            vault,
            raw_mode,
            policy_byte,
            bypass_leader_check,
            amount,
            depositor_available,
            child_vaults,
            timestamp_aux,
        };
        let mut state = MoveState {
            global_balance,
            entries,
        };

        let got = vault_move_core(
            &req,
            &mut state,
            |addr| *equities.get(&addr).unwrap(),
            |_, _, _, _, _| {},
        );

        // Compare the native stores independently of the typed outcome checks.
        for fill in [0xa5, 0x5a] {
            let mut expected = [fill; 36];
            let returned = match cols[15] {
                "ok" => {
                    expected[..8].copy_from_slice(&0x8000_0000_0000_0004u64.to_le_bytes());
                    expected[8..16].copy_from_slice(&parse_hex_u64(cols[17]).to_le_bytes());
                    expected[16..].copy_from_slice(&parse_addr(cols[18]));
                    true
                }
                "err" => {
                    expected[..8].copy_from_slice(&0x8000_0000_0000_0019u64.to_le_bytes());
                    expected[16..18].copy_from_slice(&parse_hex_u16(cols[16]).to_le_bytes());
                    true
                }
                "panic_neg" | "panic_missing" => false,
                other => panic!("unexpected outcome {other} on case {name}"),
            };
            let mut actual = [fill; 36];
            assert_eq!(got.write_result_prefix(&mut actual), returned, "{name}");
            assert_eq!(actual, expected, "result prefix {name}");
        }

        match cols[15] {
            "ok" => {
                ok_count += 1;
                let want_amt_bits = parse_hex_u64(cols[17]);
                let want_vault = parse_addr(cols[18]);
                let want_veq: i64 = cols[19].parse().expect("vault_equity");
                let want_ovf = parse_overflows(cols[20]);
                let want_bal: i64 = cols[21].parse().expect("final_balance");
                let want_u64: u64 = cols[22].parse().expect("final_u64");
                let want_i64: i64 = cols[23].parse().expect("final_i64");
                let want_mid = parse_bytes12(cols[24]);
                let want_aux = parse_bytes12(cols[25]);
                match got {
                    MoveOutcome::Accepted {
                        amount_usd,
                        vault: got_vault,
                        vault_equity_before,
                        overflows,
                    } => {
                        assert_eq!(amount_usd.to_bits(), want_amt_bits, "case {name}: amount_usd");
                        assert_eq!(got_vault, want_vault, "case {name}: vault");
                        assert_eq!(vault_equity_before, want_veq, "case {name}: vault_equity");
                        assert_eq!(overflows, want_ovf, "case {name}: overflows");
                        assert_eq!(state.global_balance, want_bal, "case {name}: global_balance");
                        let rec = state.entries.get(&depositor).expect("depositor entry");
                        assert_eq!(rec.deposited_u64, want_u64, "case {name}: deposited_u64");
                        assert_eq!(rec.net_i64, want_i64, "case {name}: net_i64");
                        assert_eq!(rec.mid, want_mid, "case {name}: mid preserved");
                        assert_eq!(rec.timestamp_aux, want_aux, "case {name}: aux updated");
                    }
                    other => panic!("case {name}: expected Accepted, got {other:?}"),
                }
            }
            "err" => {
                err_count += 1;
                let want_code = parse_hex_u16(cols[16]);
                assert_eq!(
                    got,
                    MoveOutcome::Rejected { reason: want_code },
                    "case {name}: reject code"
                );
            }
            "panic_neg" => {
                panic_count += 1;
                assert_eq!(
                    got,
                    MoveOutcome::NegativeAmountPanic,
                    "case {name}: expected NegativeAmountPanic"
                );
            }
            "panic_missing" => {
                panic_count += 1;
                assert_eq!(
                    got,
                    MoveOutcome::MissingDepositorAfterSettlePanic,
                    "case {name}: expected MissingDepositorAfterSettlePanic"
                );
            }
            other => panic!("unexpected outcome {other} on case {name}"),
        }
        count += 1;
    }

    assert!(count >= 200, "expected >= 200 rows, got {count}");
    assert!(ok_count > 0 && err_count > 0 && panic_count > 0);
}

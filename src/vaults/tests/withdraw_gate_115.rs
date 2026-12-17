//! Node #115 binary-grounded differential replay for `Vault::withdraw_gate` (`0x44ab4a0..0x44abfaf`).
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Rows in `withdraw_gate_115.tsv` are generated offline by interpreting the authenticated
//! `.eh_frame` FDE `0x44ab4a0..0x44abfaf` (and real callee `0x45578e0..0x4557acc`) with
//! `tools/x86_115.py` via `research/work-items/RE-001-node115-vaults-behavior-gates/verify.py`.

use std::collections::BTreeMap;

use vaults::withdraw::{
    evaluate_withdraw_gate, GateDateTime, WithdrawDepositor, WithdrawGateOutcome,
    WithdrawGateRequest,
};
use vaults::Address;

const ROWS: &str = include_str!("withdraw_gate_115.tsv");

fn parse_addr(hex: &str) -> Address {
    assert_eq!(hex.len(), 40, "expected 40-char hex address, got {hex}");
    let mut out = [0u8; 20];
    for i in 0..20 {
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

fn parse_time(s: &str) -> GateDateTime {
    let parts: Vec<&str> = s.split(':').collect();
    assert_eq!(parts.len(), 3, "bad time triple: {s}");
    GateDateTime {
        date_days: parts[0].parse().expect("date_days"),
        seconds: parts[1].parse().expect("seconds"),
        nanos: parts[2].parse().expect("nanos"),
    }
}

#[test]
fn withdraw_gate_replays_node115_tsv_bit_for_bit() {
    let mut lines = ROWS.lines();
    let header = lines.next().expect("header");
    assert!(header.starts_with("case\tvault_tag\tstore\t"));

    let mut count = 0usize;
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 25, "column count mismatch on line: {line}");

        let name = cols[0];
        let vault_tag: u64 = cols[1].parse().expect("vault_tag");
        let _store = cols[2];
        let vault_key = parse_addr(cols[3]);
        let self_key = parse_addr(cols[4]);
        let search_key = parse_addr(cols[5]);

        let mut equities: BTreeMap<Address, i64> = BTreeMap::new();
        let vault_own_equity: i64 = cols[7].parse().expect("vault_own_equity");
        equities.insert(vault_key, vault_own_equity);

        let mut child_vaults = Vec::new();
        if cols[6] != "-" {
            for item in cols[6].split(',') {
                let (k_hex, eq_str) = item.split_once('=').expect("child k=eq");
                let addr = parse_addr(k_hex);
                let eq: i64 = eq_str.parse().expect("child equity");
                child_vaults.push(addr);
                equities.insert(addr, eq);
            }
        }

        let mut depositors: BTreeMap<Address, WithdrawDepositor> = BTreeMap::new();
        if cols[8] != "-" {
            for item in cols[8].split(',') {
                let parts: Vec<&str> = item.split(':').collect();
                assert_eq!(parts.len(), 5, "depositor entry: {item}");
                let addr = parse_addr(parts[0]);
                let share_fraction = f64::from_bits(parse_hex_u64(parts[1]));
                let unlock_time = GateDateTime {
                    date_days: parts[2].parse().expect("u_day"),
                    seconds: parts[3].parse().expect("u_sec"),
                    nanos: parts[4].parse().expect("u_nano"),
                };
                depositors.insert(
                    addr,
                    WithdrawDepositor {
                        share_fraction,
                        unlock_time,
                    },
                );
            }
        }

        let req = WithdrawGateRequest {
            vault_tag,
            vault_leader_key: vault_key,
            self_leader_key: self_key,
            depositor: search_key,
            child_vaults,
            request_time: parse_time(cols[9]),
            mode: cols[10].parse().expect("mode"),
            requested_amount: cols[11].parse().expect("requested_amount"),
            available_amount: cols[12].parse().expect("available_amount"),
            enforce_min_remaining: cols[13].parse::<u64>().expect("mode2") == 1,
            min_remaining_vault: cols[14].parse().expect("min_remaining"),
            locked_amount: cols[15].parse().expect("locked_amount"),
            kind_flag: cols[16].parse::<u8>().expect("kind_flag") != 0,
        };

        let got = evaluate_withdraw_gate(&req, &depositors, |addr| *equities.get(&addr).unwrap());

        match cols[17] {
            "ok" => {
                ok_count += 1;
                let want_kind: u8 = cols[19].parse().expect("kind");
                let want_shown = if cols[20] == "-" {
                    None
                } else {
                    Some(parse_hex_u64(cols[20]))
                };
                let want_taken: i64 = cols[21].parse().expect("taken");
                let want_ratio = parse_hex_u64(cols[22]);
                let want_veq: i64 = cols[23].parse().expect("vault_equity");
                let want_ovf: usize = cols[24].parse().expect("sum_overflows");
                match got {
                    WithdrawGateOutcome::Admitted {
                        kind,
                        shown_ratio,
                        taken,
                        ratio,
                        vault_equity,
                        sum_overflows,
                    } => {
                        assert_eq!(kind, want_kind, "case {name}: kind");
                        assert_eq!(
                            shown_ratio.map(f64::to_bits),
                            want_shown,
                            "case {name}: shown_ratio"
                        );
                        assert_eq!(taken, want_taken, "case {name}: taken");
                        assert_eq!(ratio.to_bits(), want_ratio, "case {name}: ratio");
                        assert_eq!(vault_equity, want_veq, "case {name}: vault_equity");
                        assert_eq!(sum_overflows, want_ovf, "case {name}: sum_overflows");
                    }
                    other => panic!("case {name}: expected Admitted, got {other:?}"),
                }
            }
            "err" => {
                err_count += 1;
                let want_code = parse_hex_u16(cols[18]);
                assert_eq!(
                    got,
                    WithdrawGateOutcome::Rejected { code: want_code },
                    "case {name}: error code"
                );
            }
            other => panic!("unexpected outcome {other} on case {name}"),
        }
        count += 1;
    }

    assert!(count >= 200, "expected >= 200 rows, got {count}");
    assert!(ok_count > 0 && err_count > 0);
}

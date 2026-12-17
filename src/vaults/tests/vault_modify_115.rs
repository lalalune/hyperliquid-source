//! Node #115 binary-grounded differential replay for `Vault::modify` (`0x44ad030..0x44ad9d4`).
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Rows in `vault_modify_115.tsv` are generated offline by interpreting the authenticated
//! `.eh_frame` FDE `0x44ad030..0x44ad9d4` with `tools/x86_115.py` via
//! `research/work-items/RE-001-node115-vaults-behavior-gates/verify.py`.

use vaults::modify::{
    apply_vault_modify, VaultModifyAction, VaultModifyChecks, VaultModifyError, VaultModifyState,
    TAG_OK,
};
use vaults::Address;

const ROWS: &str = include_str!("vault_modify_115.tsv");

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

fn parse_opt_u64(s: &str) -> Option<u64> {
    if s == "-" {
        None
    } else {
        Some(s.parse().expect("u64"))
    }
}

fn parse_opt_u8(s: &str) -> Option<u8> {
    if s == "-" {
        None
    } else {
        Some(s.parse().expect("u8"))
    }
}

#[test]
fn vault_modify_replays_node115_tsv_bit_for_bit() {
    let mut lines = ROWS.lines();
    let header = lines.next().expect("header");
    assert!(header.starts_with("case\trel_in\t"));

    let mut count = 0usize;
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 29, "column count mismatch on line: {line}");

        let name = cols[0];
        let rel_in: u64 = cols[1].parse().expect("rel_in");
        let init_name_len: usize = cols[2].parse().expect("init_name_len");
        let init_desc_len: usize = cols[3].parse().expect("init_desc_len");
        let init_comm = f64::from_bits(parse_hex_u64(cols[4]));
        let init_lockup = f64::from_bits(parse_hex_u64(cols[5]));
        let vault_addr = parse_addr(cols[6]);
        let init_b5: u8 = cols[7].parse().expect("init_b5");
        let init_b6: u8 = cols[8].parse().expect("init_b6");
        let init_b7: u8 = cols[9].parse().expect("init_b7");

        let action_addr = parse_addr(cols[10]);
        let convert_to_parent = cols[11].parse::<u8>().expect("convert") != 0;
        let act_name_len = parse_opt_u64(cols[12]).map(|v| v as usize);
        let act_desc_len = parse_opt_u64(cols[13]).map(|v| v as usize);
        let act_lockup = parse_opt_u64(cols[14]);
        let act_comm = parse_opt_u64(cols[15]);
        let act_b5 = parse_opt_u8(cols[16]);
        let act_b6 = parse_opt_u8(cols[17]);
        let act_b7 = parse_opt_u8(cols[18]);

        let margin_ntl: u64 = cols[19].parse().expect("margin_ntl");
        let perp_positions: Vec<i64> = if cols[20] == "-" {
            Vec::new()
        } else {
            cols[20]
                .split(',')
                .map(|v| v.parse().expect("szi"))
                .collect()
        };
        let spot_balances: Vec<(u64, u64)> = if cols[21] == "-" {
            Vec::new()
        } else {
            cols[21]
                .split(',')
                .map(|pair| {
                    let (t, h) = pair.split_once(':').expect("total:hold");
                    (t.parse().expect("total"), h.parse().expect("hold"))
                })
                .collect()
        };

        let mut state = VaultModifyState {
            relationship_tag: rel_in,
            name: "a".repeat(init_name_len),
            description: "d".repeat(init_desc_len),
            leader_commission: init_comm,
            lockup_seconds: init_lockup,
            vault_address: vault_addr,
            allow_deposits: init_b5,
            always_close_on_withdraw: init_b6,
            flag_b7: init_b7,
        };
        let action = VaultModifyAction {
            vault_address: action_addr,
            convert_to_parent,
            name: act_name_len.map(|n| "n".repeat(n)),
            description: act_desc_len.map(|n| "x".repeat(n)),
            lockup_seconds: act_lockup,
            leader_commission_bps: act_comm,
            allow_deposits: act_b5,
            always_close_on_withdraw: act_b6,
            flag_b7: act_b7,
        };
        let checks = VaultModifyChecks {
            margin_summary_ntl_pos: margin_ntl,
            perp_positions,
            spot_balances,
        };

        let got = apply_vault_modify(&mut state, action, &checks);

        let want_tag = parse_hex_u16(cols[22]);
        let want_payload = parse_opt_u64(cols[23]);
        let want_rel: u64 = cols[24].parse().expect("rel_out");
        let want_name_len: usize = cols[25].parse().expect("name_len_out");
        let want_desc_len: usize = cols[26].parse().expect("desc_len_out");
        let want_comm_bits = parse_hex_u64(cols[27]);
        let want_tail: Vec<u64> = cols[28]
            .split(':')
            .map(|tok| {
                if let Some(hex) = tok.strip_prefix("0x") {
                    u64::from_str_radix(hex, 16).expect("hex")
                } else {
                    tok.parse().expect("u64")
                }
            })
            .collect();
        assert_eq!(want_tail.len(), 4, "tail lockup:b5:b6:b7 on case {name}");

        if want_tag == TAG_OK {
            ok_count += 1;
            assert_eq!(got, Ok(()), "case {name}: expected Ok");
        } else {
            err_count += 1;
            let err = got.expect_err(&format!("case {name}: expected Err({want_tag:#x})"));
            assert_eq!(err.tag(), want_tag, "case {name}: err tag");
            match err {
                VaultModifyError::NameOuterTooLong { len }
                | VaultModifyError::DescriptionOuterTooLong { len } => {
                    assert_eq!(want_payload, Some(len as u64), "case {name}: len payload");
                }
                VaultModifyError::InvalidAmount { value } => {
                    assert_eq!(want_payload, Some(value), "case {name}: amount payload");
                }
                _ => {
                    assert_eq!(want_payload, None, "case {name}: no payload");
                }
            }
        }

        assert_eq!(state.relationship_tag, want_rel, "case {name}: rel_out");
        assert_eq!(state.name.len(), want_name_len, "case {name}: name_len_out");
        assert_eq!(
            state.description.len(),
            want_desc_len,
            "case {name}: desc_len_out"
        );
        assert_eq!(
            state.leader_commission.to_bits(),
            want_comm_bits,
            "case {name}: comm_out"
        );
        assert_eq!(
            state.lockup_seconds.to_bits(),
            want_tail[0],
            "case {name}: lockup_out"
        );
        assert_eq!(state.allow_deposits, want_tail[1] as u8, "case {name}: b5");
        assert_eq!(
            state.always_close_on_withdraw, want_tail[2] as u8,
            "case {name}: b6"
        );
        assert_eq!(state.flag_b7, want_tail[3] as u8, "case {name}: b7");
        count += 1;
    }

    assert!(count >= 120, "expected >= 120 rows, got {count}");
    assert!(ok_count > 0 && err_count > 0);
}

//! Replays rows interpreted from node #115's protocol/liquidator vault sets:
//! - `0x421a3c0..0x421a51b` (`PROTECTED_VAULT_SET_A`: negative-equity exemption in `0x44ae810`)
//! - `0x421a520..0x421a67b` (`PROTECTED_VAULT_SET_B`: HLP / liquidator 5% leader-share exemption)
//! (RE-001-node115-vaults-behavior-vectors).

use vaults::deposit::{PROTECTED_VAULT_SET_A, PROTECTED_VAULT_SET_B};
use vaults::Address;

fn hex_addr(text: &str) -> Address {
    assert_eq!(text.len(), 40, "bad addr {text}");
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn protected_vault_set_a_matches_interpreted_binary_rows() {
    let mut checked = 0usize;
    let mut matched = 0usize;
    for row in include_str!("protected_vault_set_a_115.tsv").lines().skip(1) {
        let f: Vec<&str> = row.split('\t').collect();
        let addr = hex_addr(f[0]);
        let want = f[1] != "0";
        let got = PROTECTED_VAULT_SET_A.contains(&addr);
        assert_eq!(got, want, "{row}");
        if want {
            matched += 1;
        }
        checked += 1;
    }
    assert_eq!(matched, 8);
    assert!(checked >= 48, "checked={checked}");
}

#[test]
fn protected_vault_set_b_matches_interpreted_binary_rows() {
    let mut checked = 0usize;
    let mut matched = 0usize;
    for row in include_str!("protected_vault_set_b_115.tsv").lines().skip(1) {
        let f: Vec<&str> = row.split('\t').collect();
        let addr = hex_addr(f[0]);
        let want = f[1] != "0";
        let got = PROTECTED_VAULT_SET_B.contains(&addr);
        assert_eq!(got, want, "{row}");
        if want {
            matched += 1;
        }
        checked += 1;
    }
    assert_eq!(matched, 8);
    assert!(checked >= 48, "checked={checked}");
}

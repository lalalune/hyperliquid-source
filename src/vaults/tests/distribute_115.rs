//! Replays rows interpreted from node #115's `Vault::distribute` (`0x44a97b0..0x44aad40`)
//! (RE-001-node115-vaults-behavior-vectors).

use std::panic::{catch_unwind, AssertUnwindSafe};
use vaults::distribute::{
    distribute_vault, VaultDistributeOutcome, VaultFollowerDistributeState,
};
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
fn distribute_matches_interpreted_binary_rows() {
    let mut checked = 0usize;
    let mut ok_rows = 0usize;
    let mut rejected_rows = 0usize;
    let mut panic_rows = 0usize;

    for row in include_str!("distribute_115.tsv").lines().skip(1) {
        let f: Vec<&str> = row.split('\t').collect();
        let requested_usd: Option<u64> = if f[0] == "-" {
            None
        } else {
            Some(f[0].parse().unwrap())
        };
        let vault_equity: i64 = f[1].parse().unwrap();
        let max_distributable: u64 = f[2].parse().unwrap();
        let vault_withdrawable: u64 = f[3].parse().unwrap();
        let leader_commission = f64::from_bits(hex_u64(f[4]));
        let mut followers: Vec<VaultFollowerDistributeState> = if f[5] == "-" {
            Vec::new()
        } else {
            f[5].split(';')
                .map(|item| {
                    let p: Vec<&str> = item.split(':').collect();
                    VaultFollowerDistributeState {
                        user: hex_addr(p[0]),
                        weight_fraction: f64::from_bits(hex_u64(p[1])),
                        vault_entry_usd: p[2].parse().unwrap(),
                        net_deposit: p[3].parse().unwrap(),
                    }
                })
                .collect()
        };

        let want_outcome = f[6];
        let want_tag = f[7];

        if want_outcome == "panic" {
            let res = catch_unwind(AssertUnwindSafe(|| {
                distribute_vault(
                    requested_usd,
                    vault_equity,
                    max_distributable,
                    vault_withdrawable,
                    leader_commission,
                    &mut followers,
                )
            }));
            assert!(res.is_err(), "{row}: expected panic on negative vault_entry_usd");
            // Earlier followers before the panicking row must match the binary's updated state.
            let got_fols: String = followers
                .iter()
                .map(|x| format!("{}:{}", x.vault_entry_usd, x.net_deposit))
                .collect::<Vec<_>>()
                .join(";");
            assert_eq!(got_fols, f[13], "{row}");
            panic_rows += 1;
            checked += 1;
            continue;
        }

        let got = distribute_vault(
            requested_usd,
            vault_equity,
            max_distributable,
            vault_withdrawable,
            leader_commission,
            &mut followers,
        );

        match (want_outcome, got) {
            ("rejected", VaultDistributeOutcome::Rejected { tag }) => {
                assert_eq!(tag, hex_u64(want_tag) as u16, "{row}");
                rejected_rows += 1;
            }
            (
                "ok",
                VaultDistributeOutcome::Ok {
                    tag,
                    distributed_usd,
                    total_follower_ledger_change,
                    total_commission_usd,
                    leader_residual,
                    payouts,
                },
            ) => {
                assert_eq!(tag, hex_u64(want_tag) as u16, "{row}");
                assert_eq!(distributed_usd, f[8].parse::<u64>().unwrap(), "{row}");
                assert_eq!(
                    total_follower_ledger_change,
                    f[9].parse::<i64>().unwrap(),
                    "{row}"
                );
                assert_eq!(total_commission_usd, f[10].parse::<i64>().unwrap(), "{row}");
                assert_eq!(leader_residual, f[11].parse::<i64>().unwrap(), "{row}");
                let warnings = payouts.iter().filter(|p| p.non_positive_warning).count();
                assert_eq!(warnings, f[12].parse::<usize>().unwrap(), "{row}");

                let got_fols: String = if followers.is_empty() {
                    "-".to_string()
                } else {
                    followers
                        .iter()
                        .zip(payouts.iter())
                        .map(|(st, p)| {
                            format!(
                                "{}:{}:{}:{}",
                                st.vault_entry_usd,
                                st.net_deposit,
                                p.transfer_to_user,
                                p.commission_usd
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(";")
                };
                assert_eq!(got_fols, f[13], "{row}");
                ok_rows += 1;
            }
            (w, g) => panic!("outcome mismatch for {row}: want {w}, got {g:?}"),
        }
        checked += 1;
    }

    assert!(checked >= 55, "checked={checked}");
    assert!(ok_rows >= 35, "ok_rows={ok_rows}");
    assert!(rejected_rows >= 14, "rejected_rows={rejected_rows}");
    assert!(panic_rows >= 2, "panic_rows={panic_rows}");
}

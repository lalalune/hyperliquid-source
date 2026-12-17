//! Replays rows interpreted from node #115's `Vault::new` (`0x44ae320..0x44ae805`)
//! (RE-001-node115-vaults-behavior-vectors).

use vaults::lifecycle::{validate_new_vault, NewVaultError};

fn hex_u64(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn vault_new_matches_interpreted_binary_rows() {
    let mut checked = 0usize;
    let mut ok_rows = 0usize;
    let mut validation_err_rows = 0usize;
    let mut deposit_err_rows = 0usize;

    for row in include_str!("vault_new_115.tsv").lines().skip(1) {
        let f: Vec<&str> = row.split('\t').collect();
        let initial_usd: u64 = f[0].parse().unwrap();
        let name_len: usize = f[1].parse().unwrap();
        let desc_len: usize = f[3].parse().unwrap();
        let chain_id: u8 = f[5].parse().unwrap();
        let zero_comm = f[6] != "0";
        let dep_ok = f[7] != "0";
        let status: u64 = f[8].parse().unwrap();
        let err_tag = f[9];
        let err_payload = f[10];
        let drop_vault: usize = f[16].parse().unwrap();

        let name = "a".repeat(name_len);
        let desc = "b".repeat(desc_len);
        let got = validate_new_vault(initial_usd, &name, &desc, chain_id, zero_comm);

        if status == 0 {
            assert!(dep_ok, "{row}");
            let cfg = got.unwrap_or_else(|e| panic!("{row}: unexpected err {e:?}"));
            assert_eq!(cfg.initial_usd, initial_usd, "{row}");
            assert_eq!(cfg.leader_commission.to_bits(), hex_u64(f[12]), "{row}");
            assert_eq!(cfg.lockup_seconds.to_bits(), hex_u64(f[13]), "{row}");
            assert_eq!(f[11], if zero_comm { "1" } else { "0" }, "{row}");
            assert_eq!(f[14], "0x100", "{row}");
            ok_rows += 1;
        } else if drop_vault == 1 {
            // Validation passed and deposit_move_core returned Err(0x0a), dropping the Vault.
            assert!(!dep_ok, "{row}");
            assert_eq!(err_tag, "0xa", "{row}");
            assert!(got.is_ok(), "{row}: expected validation Ok before deposit Err, got {got:?}");
            deposit_err_rows += 1;
        } else {
            let err = got.expect_err(&format!("{row}: expected validation Err"));
            let want_tag = hex_u64(err_tag) as u16;
            assert_eq!(err.tag(), want_tag, "{row}: {err:?}");
            match err {
                NewVaultError::InvalidUsdAmount { amount } => {
                    assert_eq!(amount.to_string(), err_payload, "{row}");
                }
                NewVaultError::NameOuterTooLong { len }
                | NewVaultError::DescriptionOuterTooLong { len } => {
                    assert_eq!(len.to_string(), err_payload, "{row}");
                }
                _ => assert_eq!(err_payload, "-", "{row}"),
            }
            validation_err_rows += 1;
        }
        checked += 1;
    }

    assert_eq!(checked, 189);
    assert!(ok_rows >= 40, "ok_rows={ok_rows}");
    assert!(deposit_err_rows >= 40, "deposit_err_rows={deposit_err_rows}");
    assert!(validation_err_rows >= 60, "validation_err_rows={validation_err_rows}");
}

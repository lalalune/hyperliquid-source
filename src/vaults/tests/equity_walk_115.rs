//! Replays rows interpreted from node #115's `Vault::vault_equity` (`0x44aad40`)
//! (RE-010-node115-vault-equity-walk).

use vaults::lifecycle::aggregate_vault_equity;

fn address(number: &str) -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes[12..].copy_from_slice(&number.parse::<u64>().unwrap().to_be_bytes());
    bytes
}

#[test]
fn equity_looks_up_the_vault_then_every_stored_key() {
    let mut checked = 0;
    for row in include_str!("equity_walk_115.tsv").lines().skip(1) {
        let field: Vec<&str> = row.split('\t').collect();
        let mode = field[0].parse().unwrap();
        let parent = address(field[1]);
        let keys: Vec<_> = field[2].split(',').filter(|key| *key != "-").map(address).collect();
        let amounts: Vec<i64> = field[3].split(',').map(|amount| amount.parse().unwrap()).collect();

        let mut lookups = Vec::new();
        let (total, overflows) = aggregate_vault_equity(parent, mode, &keys, |key| {
            lookups.push(key);
            amounts[lookups.len() - 1]
        });

        let mut expected = vec![parent];
        if mode == 2 {
            expected.extend(&keys);
        }
        assert_eq!(lookups, expected, "{row}");
        assert_eq!(total.to_string(), field[4], "{row}");
        assert_eq!(overflows.to_string(), field[5], "{row}");
        checked += 1;
    }
    assert_eq!(checked, 48);
}

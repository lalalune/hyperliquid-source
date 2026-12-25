//! #115 0x1aec430 → 0x1949fc0 with populated user_states.
use node115_abci::state::state_guards::GuardError;
use node115_abci::state::state_scalars::ScalarError;
use node115_abci::state::state_vaults::decode_vault_lockups;

const ROWS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-vault-withdrawal/follower-balances/values.tsv"
);

fn cases() -> impl Iterator<Item = (&'static str, Vec<u8>, &'static str)> {
    ROWS.lines().skip(1).map(|line| {
        let mut parts = line.split('\t');
        let label = parts.next().unwrap();
        let data = parts.next().unwrap();
        let bytes = (0..data.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&data[i..i + 2], 16).unwrap())
            .collect();
        (label, bytes, parts.next().unwrap())
    })
}

#[test]
fn invalid_balances_propagate_to_vault() {
    let mut count = 0;
    for (label, bytes, result) in cases().filter(|(_, _, r)| !r.starts_with("ok:")) {
        let error = decode_vault_lockups(&bytes).expect_err(label);
        let rendered = match error {
            GuardError::NtliOverflow(n) => {
                format!("invalid value {n} for NtliPriv when visiting u64")
            }
            GuardError::Scalar(ScalarError::NtlNegative(n)) => {
                format!("invalid value {n} for NtlPriv when visiting i64")
            }
            GuardError::Scalar(ScalarError::InvalidLength(0)) => match label {
                "b:90" => "invalid length 0, expected u64 for NtlPriv".into(),
                "n:90" => "invalid length 0, expected i64 for NtliPriv".into(),
                _ => panic!("unexpected length error for {label}"),
            },
            GuardError::MissingField(key) => format!("missing field `{key}`"),
            GuardError::DuplicateField(key) => format!("duplicate field `{key}`"),
            _ => error.to_string(),
        };
        assert_eq!(rendered, result, "{label}");
        count += 1;
    }
    assert_eq!(count, 54);
}

#[test]
fn preserved_fraction_basis_and_signed_change() {
    let mut count = 0;
    for (label, mut bytes, result) in cases().filter(|(_, _, r)| r.starts_with("ok:")) {
        let end = bytes.len();
        bytes.push(0xc1);
        let (vault, used) = decode_vault_lockups(&bytes).unwrap();
        assert_eq!(used, end, "{label}");
        assert_eq!(vault.user_states.len(), 1);
        let row = vault.user_states.values().next().unwrap();
        assert_eq!(
            format!(
                "ok:{:016x}:{}:{}",
                row.ownership.fraction.0, row.ownership.basis.0, row.net_ledger_change.0,
            ),
            result,
            "{label}"
        );
        count += 1;
    }
    assert_eq!(count, 86);
}

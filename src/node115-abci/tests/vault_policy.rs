//! #115 0x1aec430 fields 0, 1, 6, 7, 9, 11, and 12.
use node115_abci::state::state_guards::GuardError;
use node115_abci::state::state_times::TimeError;
use node115_abci::state::state_vaults::decode_vault_lockups;

fn cases() -> impl Iterator<Item = (&'static str, Vec<u8>, &'static str)> {
    let rows = include_str!(
        "../../../research/work-items/RE-010-node115-vault-withdrawal/vault-policy/values.tsv"
    );
    rows.lines().skip(1).map(|line| {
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
fn policy_errors_propagate_to_vault() {
    let mut count = 0;
    for (label, data, result) in cases().filter(|(_, _, r)| !r.starts_with("ok:")) {
        let error = decode_vault_lockups(&data).expect_err(label);
        let expected = match result {
            "invalid type: unit value, expected a string" => "invalid_type:unit",
            "invalid value: byte array, expected a string" => "invalid_value:bytes",
            "invalid type: map, expected variant identifier" => "invalid_type:map",
            "invalid type: sequence, expected variant identifier" => "invalid_type:seq",
            s if s.starts_with("unknown variant ") => "unknown_variant",
            s => s,
        };
        let rendered = match error {
            GuardError::Time(TimeError::Utf8 { .. }) => "utf8".to_string(),
            GuardError::MissingField(key) => format!("missing field `{key}`"),
            GuardError::DuplicateField(key) => format!("duplicate field `{key}`"),
            _ => error.to_string(),
        };
        assert_eq!(rendered, expected, "{label}");
        count += 1;
    }
    assert_eq!(count, 111);
}

#[test]
fn policy_bytes_and_text_survive_readback() {
    use node115_abci::state::state_vaults::VaultStatus;
    let mut count = 0;
    for (label, mut bytes, result) in cases().filter(|(_, _, r)| r.starts_with("ok:")) {
        let end = bytes.len();
        bytes.push(0xc1);
        let (row, used) = decode_vault_lockups(&bytes).unwrap();
        assert_eq!(used, end);
        let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
        let flags = [
            row.is_closed,
            row.allow_deposits,
            row.always_close_on_withdraw,
            row.status == VaultStatus::U,
        ];
        let flags: String = flags.iter().map(|b| if *b { "01" } else { "00" }).collect();
        assert_eq!(
            format!(
                "ok:{}:{}:{:016x}:{flags}",
                hex(&row.name),
                hex(&row.description),
                row.leader_commission.0
            ),
            result,
            "{label}"
        );
        count += 1;
    }
    assert_eq!(count, 76);
}

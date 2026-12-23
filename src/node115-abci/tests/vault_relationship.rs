//! #115 0x1aec430 → 0x1994cc0 reads field 10 of a Vault.
use node115_abci::state::state_guards::GuardError;
use node115_abci::state::state_vaults::decode_vault_lockups;

fn cases() -> impl Iterator<Item = (&'static str, Vec<u8>, &'static str)> {
    let rows = include_str!(
        "../../../research/work-items/RE-010-node115-vault-withdrawal/vault-relationship/values.tsv"
    );
    let payloads = include_str!(
        "../../../research/work-items/RE-010-node115-vault-withdrawal/relationship-buffer/values.tsv"
    );
    let rows = rows.lines().skip(1).chain(payloads.lines().skip(1));
    rows.map(|line| {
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

// Some target formatters ran through to the allocated string. Compare
// categories and values, as for the other #115 state readers.
fn error_code(s: &str) -> String {
    if let Some((prefix, _)) = s.split_once(", expected ") {
        if let Some(n) = prefix.strip_prefix("invalid length ") {
            return format!("invalid_length:{n}");
        }
        return match prefix {
            "invalid type: map" => "invalid_type:map",
            "invalid type: sequence" => "invalid_type:seq",
            "invalid type: unit value" => "invalid_type:unit",
            "invalid type: byte array" => "invalid_type:bytes",
            "invalid type: newtype struct" => "invalid_type:newtype_struct",
            p if p.starts_with("invalid type: string ") => "invalid_type:str",
            "invalid value: integer `-1`" => "invalid_value:signed:-1",
            "invalid type: integer `0`" => "invalid_type:unsigned:0",
            "invalid value: integer `3`" => "invalid_value:unsigned:3",
            p if p.starts_with("unknown variant ") => "unknown_variant",
            _ => panic!("{s}"),
        }
        .into();
    }
    s.to_owned()
}

#[test]
fn reject_invalid_tags_contents_and_address_lists() {
    let mut count = 0;
    for (label, data, result) in cases().filter(|(_, _, s)| !s.starts_with("ok:")) {
        let error = decode_vault_lockups(&data).expect_err(label);
        let actual = match error {
            GuardError::MissingField(k) => format!("missing field `{k}`"),
            GuardError::DuplicateField(k) => format!("duplicate field `{k}`"),
            GuardError::UserHexChar(c, i) => format!("invalid hex character: {c}, at {i}"),
            _ => error.to_string(),
        };
        assert_eq!(actual, error_code(result), "{label}");
        count += 1;
    }
    assert_eq!(count, 68 + 76);
}

#[test]
fn relationship_and_children_survive_both_vault_forms() {
    use node115_abci::state::state_vaults::VaultRelationship;
    let mut count = [0; 3];
    for (label, mut bytes, expected) in cases().filter(|(_, _, s)| s.starts_with("ok:")) {
        let end = bytes.len();
        bytes.push(0xc1);
        let (vault, used) = decode_vault_lockups(&bytes).unwrap();
        assert_eq!(used, end, "{label}");
        let actual = match vault.relationship {
            VaultRelationship::Normal => {
                count[0] += 1;
                "ok:0".to_owned()
            }
            VaultRelationship::Child => {
                count[1] += 1;
                "ok:1".to_owned()
            }
            VaultRelationship::Parent { child_addresses } => {
                count[2] += 1;
                let keys: Vec<_> = child_addresses
                    .iter()
                    .map(|user| {
                        user.0
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                    })
                    .collect();
                format!("ok:2:{}", keys.join(","))
            }
        };
        assert_eq!(actual, expected, "{label}");
    }
    assert_eq!(count, [6, 10, 18 + 12]);
}

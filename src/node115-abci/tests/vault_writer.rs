//! Exact records from #115 0x28b9990 and 0x4d7ee30, then 0x1aec430.
use node115_abci::state::state_guards::GuardError;
use node115_abci::state::state_scalars::{ScalarError, Unexpected};
use node115_abci::state::state_vaults::{decode_vault_lockups, encode_vault};

const RECORDS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-vault-withdrawal/vault-write/values.tsv"
);

fn hex(data: &str) -> Vec<u8> {
    (0..data.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&data[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn both_serializers_agree_on_all_bytes() {
    let mut count = 0;
    for line in RECORDS.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        let input = hex(cols[1]);
        let (vault, used) = decode_vault_lockups(&input).unwrap();
        assert_eq!(used, input.len());
        for (named, reference) in [(true, cols[2]), (false, cols[3])] {
            let bytes = encode_vault(&vault, named).unwrap();
            assert_eq!(bytes, hex(reference), "{} named={named}", cols[0]);
            count += 1;
        }
    }
    assert_eq!(count, 40);
}

#[test]
fn named_records_round_trip_and_positional_relationships_fail() {
    let mut counts = [0; 2];
    for line in RECORDS.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        let (original, _) = decode_vault_lockups(&hex(cols[1])).unwrap();
        let named = hex(cols[2]);
        let (decoded, used) = decode_vault_lockups(&named).unwrap();
        assert_eq!(used, named.len());
        assert_eq!(original, decoded, "{}", cols[0]);
        let error = match cols[4] {
            "invalid length 1, expected adjacently tagged enum VaultRelationship" => {
                counts[0] += 1;
                ScalarError::InvalidLength(1)
            }
            "invalid type: sequence, expected struct variant VaultRelationship::Parent" => {
                counts[1] += 1;
                ScalarError::InvalidType(Unexpected::Seq)
            }
            _ => panic!("unknown refusal {}", cols[4]),
        };
        assert_eq!(
            decode_vault_lockups(&hex(cols[3])),
            Err(GuardError::Scalar(error)),
            "{}",
            cols[0]
        );
    }
    assert_eq!(counts, [18, 2]);
}

#[test]
fn longest_str16_and_first_str32() {
    let record = RECORDS.lines().nth(1).unwrap();
    let input = hex(record.split('\t').nth(1).unwrap());
    let (mut vault, _) = decode_vault_lockups(&input).unwrap();
    for (n, prefix) in [
        (65_535, b"\xda\xff\xff".as_slice()),
        (65_536, b"\xdb\x00\x01\x00\x00"),
    ] {
        vault.name = "z".repeat(n);
        for named in [false, true] {
            let bytes = encode_vault(&vault, named).unwrap();
            let start = if named { 6 } else { 1 };
            assert_eq!(&bytes[start..start + prefix.len()], prefix);
            let value = start + prefix.len();
            assert_eq!(&bytes[value..value + n], vault.name.as_bytes());
            if named {
                assert_eq!(
                    decode_vault_lockups(&bytes).unwrap(),
                    (vault.clone(), bytes.len())
                );
            }
        }
    }
}

#[test]
fn local_invalid_calendar_is_not_serialized() {
    use node115_abci::state::state_vaults::VaultWriteError;
    let source = RECORDS.lines().nth(1).unwrap().split('\t').nth(1).unwrap();
    let (mut vault, _) = decode_vault_lockups(&hex(source)).unwrap();
    vault.create_time.date.packed = 0;
    assert_eq!(
        encode_vault(&vault, true),
        Err(VaultWriteError::InvalidClock)
    );
}

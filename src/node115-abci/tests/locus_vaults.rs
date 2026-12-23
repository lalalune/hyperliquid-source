//! Replays the complete Locus.vlt values from RE-010-node115-vault-withdrawal/locus-vlt.
use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{LOCUS_FIELDS, read_state_file};
use node115_abci::state::state_guards::GuardError;
use node115_abci::state::state_records::User;
use node115_abci::state::state_vaults::read_vault_lockups;

const VAULTS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-vault-withdrawal/vault-rows/records.tsv"
);
const CASES: &str = include_str!(
    "../../../research/work-items/RE-010-node115-vault-withdrawal/locus-vlt/cases.tsv"
);

fn key(id: u64) -> User {
    let mut bytes = [0; 20];
    bytes[12..].copy_from_slice(&id.to_be_bytes());
    User(bytes)
}

fn field(named: bool, specs: &[(User, usize)], rows: &[Vec<&str>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    if specs.len() < 16 {
        bytes.push((if named { 0x80 } else { 0x90 }) | specs.len() as u8);
    } else {
        bytes.push(if named { 0xde } else { 0xdc });
        bytes.extend_from_slice(&(specs.len() as u16).to_be_bytes());
    }
    for (address, index) in specs {
        if !named {
            bytes.push(0x92);
        }
        bytes.extend_from_slice(&[0xc4, 20]);
        bytes.extend_from_slice(&address.0);
        if *index == 0 {
            bytes.extend_from_slice(b"\x81\xaflockup_duration\xff");
        } else {
            let hex = rows[*index][0];
            for i in (0..hex.len()).step_by(2) {
                bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).unwrap());
            }
        }
    }
    bytes
}

fn checkpoint(vlt: &[u8]) -> Vec<u8> {
    encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Locus { key: "vlt", .. } => out.extend_from_slice(vlt),
            _ => out.push(0),
        }
        Ok::<(), ()>(())
    })
    .unwrap()
}

#[test]
fn both_collection_encodings_preserve_keys_clocks_and_error_order() {
    assert_eq!(LOCUS_FIELDS[12], "vlt");
    let rows: Vec<Vec<_>> = VAULTS.lines().map(|s| s.split('\t').collect()).collect();
    let mut counts = [0; 3];
    for line in CASES.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let specs: Vec<_> = fields[1]
            .split(',')
            .filter(|s| *s != "-")
            .map(|s| {
                let (id, index) = s.split_once(':').unwrap();
                (key(id.parse().unwrap()), index.parse().unwrap())
            })
            .collect();
        let encoded = field(fields[0] == "map", &specs, &rows);
        let bytes = checkpoint(&encoded);
        let state = read_state_file(&bytes).unwrap();
        assert_eq!(state.locus.fields[12], Some(encoded.as_slice()));
        let result = read_vault_lockups(&state);
        match fields[3] {
            "tree" | "deque" => {
                let values = result.unwrap();
                assert_eq!(values.len(), specs.len());
                let order = fields[4]
                    .split(',')
                    .filter(|s| *s != "-")
                    .map(|s| key(s.parse().unwrap()));
                assert!(values.keys().copied().eq(order), "{line}");
                for (address, index) in specs {
                    let vault = &values[&address];
                    // The selected map key can differ from the inner vault address.
                    assert_eq!(vault.vault_user, key(1));
                    assert_eq!(format!("{:016x}", vault.lockup_duration.0), rows[index][1]);
                    let at = &vault.user_states[&key(7)].last_deposit_time;
                    assert_eq!(
                        format!(
                            "{}:{}:{}",
                            at.date.packed, at.seconds_of_day, at.nanoseconds
                        ),
                        rows[index][3]
                    );
                }
                counts[0] += 1;
            }
            e => {
                assert_eq!(result.unwrap_err().to_string(), e);
                counts[if e == "custom:duplicate key" { 1 } else { 2 }] += 1;
            }
        }
    }
    assert_eq!(counts, [24, 4, 2]);
}

#[test]
fn manually_supplied_state_must_bound_the_field() {
    let bytes = checkpoint(&[0x90]);
    let mut state = read_state_file(&bytes).unwrap();
    state.locus.fields[12] = None;
    assert_eq!(
        read_vault_lockups(&state),
        Err(GuardError::MissingField("vlt"))
    );
    state.locus.fields[12] = Some(&[0x90, 0xc0]);
    assert_eq!(read_vault_lockups(&state), Err(GuardError::Desync(1)));
}

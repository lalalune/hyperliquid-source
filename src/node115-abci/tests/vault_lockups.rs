//! Complete named and positional inputs interpreted by #115 0x1aec430.
//! The final column is consumed by the vaults crate's companion test.
use node115_abci::state::state_guards::GuardError;
use node115_abci::state::state_records::User;
use node115_abci::state::state_scalars::ScalarError;
use node115_abci::state::state_vaults::decode_vault_lockups;
use node115_checkpoint_clock_text::time_producer::DateTime;

fn stamp(t: &DateTime) -> String {
    format!("{}:{}:{}", t.date.packed, t.seconds_of_day, t.nanoseconds)
}

fn address(n: u8) -> User {
    let mut bytes = [0; 20];
    bytes[19] = n;
    User(bytes)
}

#[test]
fn lockup_inputs_survive_the_enclosing_record() {
    let rows = include_str!(
        "../../../research/work-items/RE-010-node115-vault-withdrawal/vault-rows/records.tsv"
    );
    let mut checked = 0;
    for line in rows.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        let mut encoded: Vec<_> = (0..cols[0].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cols[0][i..i + 2], 16).unwrap())
            .collect();
        let end = encoded.len();
        encoded.push(0xc1);
        let (vault, used) = decode_vault_lockups(&encoded).unwrap();
        assert_eq!(used, end, "{line}");
        assert_eq!(vault.vault_user, address(1));
        assert_eq!(vault.leader, address(2));
        assert_eq!(stamp(&vault.create_time), "16138266:0:0");
        assert_eq!(format!("{:016x}", vault.lockup_duration.0), cols[1]);
        assert_eq!(vault.user_states.len(), 1);
        let follower = &vault.user_states[&address(7)];
        assert_eq!(stamp(&follower.vault_entry_time), cols[2]);
        assert_eq!(stamp(&follower.last_deposit_time), cols[3]);
        assert!(decode_vault_lockups(&encoded[..end - 1]).is_err());
        if encoded[0] == 0x8d {
            let key = b"\xaflockup_duration";
            let at = encoded.windows(key.len()).position(|w| w == key).unwrap();
            let (_, n) = node115_abci::state::state_vaults::decode_lockup_duration(
                &encoded[at + key.len()..],
            )
            .unwrap();
            encoded.drain(at..at + key.len() + n);
            encoded[0] -= 1;
            assert_eq!(
                decode_vault_lockups(&encoded),
                Err(GuardError::MissingField("lockup_duration"))
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 22);
}

#[test]
fn invalid_duration_is_not_an_absent_field() {
    assert_eq!(
        decode_vault_lockups(b"\x81\xaflockup_duration\xff"),
        Err(GuardError::Scalar(ScalarError::InvalidDuration))
    );
    assert_eq!(
        decode_vault_lockups(b"\x82\xaflockup_duration\x14\xaflockup_duration\x00"),
        Err(GuardError::DuplicateField("lockup_duration"))
    );
}

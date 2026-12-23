#[cfg(test)]
mod evm_state_checks {
    use super::node::EvmState;
    use super::state::L1Map;
    const DB: &[u8] = b"\xa6evm_db\x81\xa7NoEvmDb\x90";
    const HASHES: &[u8] = b"\xacblock_hashes\x90";

    fn decode(fields: &[&[u8]]) -> Result<EvmState, rmp_serde::decode::Error> {
        let mut bytes = vec![0x80 | fields.len() as u8];
        for field in fields {
            bytes.extend_from_slice(field);
        }
        rmp_serde::from_slice(&bytes)
    }

    #[test]
    fn map_and_sequence() {
        for state in [
            decode(&[DB, HASHES]),
            decode(&[HASHES, DB]),
            decode(&[HASHES, b"\xa1x\xc0", DB]),
            rmp_serde::from_slice(b"\x92\x81\xa7NoEvmDb\x90\x90"),
        ] {
            assert!(matches!(state.unwrap().block_hashes, L1Map::Small(v) if v.is_empty()));
        }
    }

    #[test]
    fn required_once() {
        for (field, rest, name) in [(DB, HASHES, "evm_db"), (HASHES, DB, "block_hashes")] {
            let missing = decode(&[rest]).err().unwrap();
            let duplicate = decode(&[rest, field, field]).err().unwrap();
            assert_eq!(missing.to_string(), format!("missing field `{name}`"));
            assert_eq!(duplicate.to_string(), format!("duplicate field `{name}`"));
        }
        assert!(rmp_serde::from_slice::<EvmState>(b"\x91\x81\xa7NoEvmDb\x90").is_err());
        assert!(rmp_serde::from_slice::<EvmState>(b"\x92\x81\xa7NoEvmDb\x90\x91").is_err());
    }
}

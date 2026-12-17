use node115_abci::hash_signature_tracker::{QuorumStatus, QuorumTag};

fn unknown(actual: &str, variants: &'static [&'static str]) -> String {
    assert_eq!(variants, ["Q", "N"]);
    actual.to_owned()
}

#[test]
fn single_byte_tags_and_errors() {
    for byte in 0..=u8::MAX {
        let expected = match byte {
            b'Q' => Ok(QuorumTag::Quorum),
            b'N' => Ok(QuorumTag::NoQuorum),
            0..=127 => Err(char::from(byte).to_string()),
            _ => Err("�".to_string()),
        };
        assert_eq!(QuorumTag::from_bytes_with(&[byte], unknown), expected);
        if byte.is_ascii() {
            assert_eq!(
                QuorumTag::from_str_with(&char::from(byte).to_string(), unknown),
                expected
            );
        }
    }
}

#[test]
fn exact_lengths_and_lossy_error_context() {
    for s in ["", "N\0", "Q ", "n", "Ｑ", "QN"] {
        assert_eq!(QuorumTag::from_str_with(s, unknown), Err(s.to_string()));
        assert_eq!(
            QuorumTag::from_bytes_with(s.as_bytes(), unknown),
            Err(s.to_string())
        );
    }
    assert_eq!(
        QuorumTag::from_bytes_with(b"\xffN\xe2\x82", unknown),
        Err("�N�".into())
    );
    assert_eq!(
        QuorumTag::from_str_with(QuorumStatus::NoQuorum.wire_tag(), unknown),
        Ok(QuorumTag::NoQuorum)
    );
    assert_eq!(
        QuorumTag::from_str_with(QuorumStatus::Quorum([0; 32]).wire_tag(), unknown),
        Ok(QuorumTag::Quorum)
    );
}

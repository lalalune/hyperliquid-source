use alt_state_decode::encode::{borrowed, envelope, owned, state};
use serde::Serialize;

#[test]
fn absent_ss_is_omitted_in_both_modes() {
    assert_eq!(owned(&envelope(None), false), b"\x81\xa4Hip3\x90".to_vec());
    assert_eq!(owned(&envelope(None), true), b"\x81\xa4Hip3\x80".to_vec());
}

#[test]
fn present_empty_ss_is_not_absent() {
    assert_eq!(owned(&envelope(Some(state(false, false))), false), b"\x81\xa4Hip3\x91\x90".to_vec());
    assert_eq!(owned(&envelope(Some(state(false, false))), true), b"\x81\xa4Hip3\x81\xa2ss\x80".to_vec());
}

#[test]
fn populated_ss_uses_established_field_names_and_pair_sequences() {
    assert_eq!(
        owned(&envelope(Some(state(true, true))), false),
        b"\x81\xa4Hip3\x91\x92\x91\x92\x01\x02\x91\x92\x03\x04".to_vec(),
    );
    assert_eq!(
        owned(&envelope(Some(state(true, true))), true),
        b"\x81\xa4Hip3\x81\xa2ss\x82\xa2as\x91\x92\x01\x02\xa3mes\x91\x92\x03\x04".to_vec(),
    );
}

#[test]
fn borrowed_and_owned_writers_emit_the_same_bytes() {
    for named in [false, true] {
        for value in [envelope(None), envelope(Some(state(false, false))), envelope(Some(state(true, true)))] {
            let mut out = Vec::new();
            borrowed(&value, named, &mut out);
            assert_eq!(out, owned(&value, named));
        }
    }
}

struct FailingWriter;
impl std::io::Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(std::io::ErrorKind::Other, "bounded test failure"))
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

#[test]
fn writer_failure_is_returned() {
    let value = envelope(Some(state(true, false)));
    assert!(value.serialize(&mut rmp_serde::Serializer::new(FailingWriter)).is_err());
}

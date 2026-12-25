
#[test]
fn outcome_tags_and_limits() {
    use ReadPrecompileResult::*;
    fn payload(bytes: &'static [u8]) -> Data {
        Data(std::num::NonZeroUsize::MIN, bytes, std::cell::Cell::new(0))
    }
    for (v, expected) in [
        (OutOfGas, r#""OutOfGas""#),
        (Error, r#""Error""#),
        (UnexpectedError, r#""UnexpectedError""#),
        (Ok { gas_used: 0, bytes: payload(&[]) }, r#"{"Ok":{"gas_used":0,"bytes":"0x"}}"#),
        (Ok { gas_used: u64::MAX, bytes: payload(&[0, 15, 255]) },
         r#"{"Ok":{"gas_used":18446744073709551615,"bytes":"0x000fff"}}"#),
    ] {
        for capacity in [0, 1, expected.len()-1, expected.len(), 256] {
            let mut out = Vec::with_capacity(capacity);
            serde_json::to_writer(JsonBuffer(&mut out), &v).unwrap();
            assert_eq!(out, expected.as_bytes());
        }
    }
}

#[test]
fn outcome_buffer() {
    use std::io::Write;
    let mut output = Vec::new();
    let mut expected = Vec::new();
    for byte in 0..=255u8 {
        let mut buf = JsonBuffer(&mut output);
        buf.write_all(&[]).unwrap();
        assert_eq!(buf.write(&[byte]).unwrap(), 1);
        buf.write_all(&[byte; 255]).unwrap();
        expected.extend([byte; 256]);
        assert_eq!(expected, output);
    }
}

use node115_hip3_disabled_state_codec::{read_json_unit, UnitError::*};
#[test]
fn payload_boundary() {
    for (s, outcome, tail) in [
        (" \r\n\tnull }", Ok(()), " }"),
        ("nullx", Ok(()), "x"),
        (" nul", Err(Eof), ""),
        (" \t", Err(Eof), ""),
        (" n!u", Err(InvalidLiteral), "u"),
        (" null", Ok(()), ""),
        (" nuL}", Err(InvalidLiteral), "}"),
        (" nulL}", Err(InvalidLiteral), "}"),
        (" []", Err(OtherType), "[]"),
    ] {
        let mut rest = s.as_bytes();
        assert_eq!(read_json_unit(&mut rest), outcome);
        assert_eq!(rest, tail.as_bytes());
    }
}

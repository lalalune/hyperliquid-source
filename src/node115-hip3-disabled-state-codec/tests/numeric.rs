use node115_hip3_disabled_state_codec::{read_unit_magnitude, UnitMagnitude::*};

#[test]
fn magnitude_byte_boundary() {
    for (s, result, end) in [
        ("-", Eof, 1),
        ("-é", InvalidFirstByte, 2),
        ("-00", LeadingZero, 2),
        ("-0e", Short(0), 2),
        ("-18446744073709551615.", Short(u64::MAX), 21),
        ("-18446744073709551616", Long(u64::MAX / 10), 20),
    ] {
        let mut n = 1;
        assert_eq!((read_unit_magnitude(s, &mut n), n), (result, end));
    }
}

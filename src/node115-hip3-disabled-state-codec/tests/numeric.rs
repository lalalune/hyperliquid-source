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

#[test]
fn signed_and_fractional_payloads() {
    use node115_hip3_disabled_state_codec::{read_unit_number, UnitNumber as N};
    for (s, expected) in [
        ("-0", N::Float((-0.0f64).to_bits())),
        ("-9223372036854775808", N::Signed(i64::MIN)),
        ("18446744073709551615", N::Unsigned(u64::MAX)),
        ("1.", N::Eof),
        ("1.25", N::Float(1.25f64.to_bits())),
        (
            "18446744073709551615.99",
            N::Float((u64::MAX as f64).to_bits()),
        ),
    ] {
        let neg = s.starts_with('-');
        let mut n = usize::from(neg);
        assert_eq!(read_unit_number(s, &mut n, neg), expected);
        assert_eq!(n, s.len());
    }
}

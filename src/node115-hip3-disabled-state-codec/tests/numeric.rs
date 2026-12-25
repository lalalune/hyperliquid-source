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

#[test]
fn exponent_errors_and_tail_consumption() {
    use node115_hip3_disabled_state_codec::{read_unit_numeric_payload, UnitNumber as N};
    for (s, expected, end) in [
        ("1E+", N::Eof, 3),
        ("1e-é", N::Invalid, 4),
        ("1.25e+2}", N::Float(125f64.to_bits()), 7),
        ("2e308", N::OutOfRange, 5),
        ("1e214748364899}", N::OutOfRange, 12),
        ("1e-214748364899}", N::Float(0), 15),
        ("-0e214748364899}", N::Float(1 << 63), 15),
        ("-0.01e-2147483647", N::Float(1 << 63), 17),
    ] {
        let neg = s.starts_with('-');
        let mut n = usize::from(neg);
        assert_eq!(
            (read_unit_numeric_payload(s, &mut n, neg), n),
            (expected, end),
            "{s}"
        );
    }
}

#[test]
fn discarded_integer_places_survive_suffixes() {
    use node115_hip3_disabled_state_codec::{read_unit_numeric_payload, UnitNumber as N};
    for (s, expected, end) in [
        ("18446744073709551616}", N::Float(0x43f0000000000000), 20),
        (
            "-200000000000000000099e-2!",
            N::Float((-2e18f64).to_bits()),
            25,
        ),
        (
            "20000000000000000000.99E-1",
            N::Float(2e18f64.to_bits()),
            26,
        ),
        ("20000000000000000000.", N::Eof, 21),
        ("20000000000000000000.e", N::Invalid, 21),
        ("20000000000000000000e289", N::OutOfRange, 24),
    ] {
        let neg = s.starts_with('-');
        let mut n = usize::from(neg);
        assert_eq!(
            (read_unit_numeric_payload(s, &mut n, neg), n),
            (expected, end),
            "{s}"
        );
    }
}

#[test]
fn magnitude_error_lookahead() {
    use node115_hip3_disabled_state_codec::read_positioned_magnitude;
    for (s, code, line, col, end) in [
        ("\n-01", 13, 2, 3, 3),
        ("\n-é", 13, 2, 2, 3),
        ("\n-\n", 13, 3, 0, 3),
        ("\n-", 5, 2, 1, 2),
    ] {
        let mut cursor = 2;
        let e = read_positioned_magnitude(s, &mut cursor).unwrap_err();
        assert_eq!((e.code, e.line, e.column, cursor), (code, line, col, end));
    }
}

#[test]
fn numeric_error_position_and_consumption() {
    use node115_hip3_disabled_state_codec::read_positioned_number;
    for (suffix, code, line, column, used) in [
        ("1.", 5, 2, 4, 2),
        ("1.\n!", 13, 3, 0, 2),
        ("1e\n!", 13, 3, 0, 3),
        ("1e+.\n", 13, 2, 6, 4),
        ("1.é", 13, 2, 5, 2),
        ("1eé", 13, 2, 5, 3),
        ("1e309\n", 14, 2, 7, 5),
        ("01", 13, 2, 4, 1),
        (".\n", 13, 2, 3, 1),
    ] {
        let s = format!("a\n -{suffix}");
        let mut n = 4;
        let err = read_positioned_number(&s, &mut n, true).unwrap_err();
        assert_eq!(
            (err.code, err.line, err.column, n),
            (code, line, column, 4 + used)
        );
    }
}

#[test]
fn number_callback_preserves_payload_and_repairs_only_line_zero() {
    use node115_hip3_disabled_state_codec::{
        diagnose_unit_number, NumberDiagnostic, UnexpectedNumberKind::*,
    };
    for (s, kind, bits) in [
        ("-0", Float, (-0.0_f64).to_bits()),
        ("-1", Signed, u64::MAX),
        ("18446744073709551615", Unsigned, u64::MAX),
    ] {
        let mut n = 1 + usize::from(s.starts_with('-'));
        let got = diagnose_unit_number(&format!("\n{s}\n"), &mut n, s.starts_with('-'), |k, b| {
            assert_eq!((k, b), (kind, bits));
            NumberDiagnostic {
                error: String::from("unit"),
                line: 0,
                column: 98,
            }
        })
        .unwrap();
        assert_eq!(
            (got.error.as_str(), got.line, got.column, n),
            ("unit", 2, s.len(), s.len() + 1)
        );
    }
    let got = diagnose_unit_number("1", &mut 0, false, |_, _| NumberDiagnostic {
        error: (),
        line: 7,
        column: 0,
    })
    .unwrap();
    assert_eq!((got.line, got.column), (7, 0));
    let err = diagnose_unit_number::<()>("1.\n", &mut 0, false, |_, _| panic!()).unwrap_err();
    assert_eq!((err.code, err.line, err.column), (13, 2, 0));
}

#[test]
fn integer_message_uses_callback_signedness() {
    use node115_hip3_disabled_state_codec::UnexpectedNumberKind::*;
    for (kind, bits, decimal) in [
        (Unsigned, u64::MAX, "18446744073709551615"),
        (Signed, u64::MAX, "-1"),
        (Signed, 1 << 63, "-9223372036854775808"),
        (Unsigned, 1 << 63, "9223372036854775808"),
    ] {
        assert_eq!(
            kind.integer_type_message(bits).unwrap().to_string(),
            format!("invalid type: integer `{decimal}`, expected unit")
        );
    }
    assert!(Float.integer_type_message(1 << 63).is_none());
}

#[cfg(feature = "float-message")]
#[test]
fn numeric_display_observes_float_thresholds_and_payloads() {
    use node115_hip3_disabled_state_codec::UnexpectedNumberKind::*;
    for (value, text) in [
        (-0.0_f64, "-0.0"),
        (1e-6, "1e-6"),
        (1e-5, "0.00001"),
        (1e15, "1000000000000000.0"),
        (1e16, "1e+16"),
        (f64::from_bits(1), "5e-324"),
        (f64::NEG_INFINITY, "-inf"),
        (-f64::NAN, "NaN"),
    ] {
        assert_eq!(
            Float.unit_type_message(value.to_bits()).to_string(),
            format!("invalid type: floating point `{text}`, expected unit")
        );
    }
    for kind in [Unsigned, Signed] {
        assert_eq!(
            kind.unit_type_message(u64::MAX).to_string(),
            kind.integer_type_message(u64::MAX).unwrap().to_string()
        );
    }
}

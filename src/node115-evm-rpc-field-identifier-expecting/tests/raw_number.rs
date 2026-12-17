#[path = "../raw_number.rs"]
pub mod numbers;
use numbers::{
    parse,
    raw::{visitor::data::Data::*, ParseError::Syntax},
};

#[test]
fn signed_boundaries_inside_arrays() {
    assert_eq!(
        parse("[-9223372036854775808, [18446744073709551615, -9223372036854775809]]"),
        Ok(Array(vec![
            Negative(i64::MIN),
            Array(vec![Positive(u64::MAX), Float(-9223372036854775808.)])
        ]))
    );
    let Ok(Float(x)) = parse("-0") else { panic!() };
    assert_eq!(x.to_bits(), 1 << 63);
}
#[test]
fn errors_before_suffix() {
    for (s, t, p) in [
        ("-", 5, 1),
        ("[- 1]", 13, 3),
        ("00", 13, 2),
        (" -01", 13, 4),
        ("1!", 22, 2),
        ("[1 2]", 7, 4),
    ] {
        assert_eq!(parse(s), Err(Syntax(t, p)));
    }
    assert_eq!(
        parse(&format!("-{}!", "9".repeat(309))),
        Err(Syntax(14, 310))
    );
    assert_eq!(
        parse("18446744073709551616"),
        Ok(Float(1844674407370955161u64 as f64 * 10.))
    );
}

#[test]
fn decimal_position_and_range_errors() {
    for (s, t, p) in [
        ("1.", 5, 2),
        ("[1.]", 13, 4),
        ("-1e+", 5, 4),
        ("1E-!", 13, 4),
        ("1e214748364899!", 14, 12),
        ("[1e309,0]", 14, 6),
        ("0e214748364899!", 22, 15),
    ] {
        assert_eq!(parse(s), Err(Syntax(t, p)), "{s}");
    }
}
#[test]
fn zero_sign_and_fraction_truncation() {
    for s in [
        "-0.0",
        "-0e214748364899",
        "-9.9E-2147483647",
        "-1e-214748364899",
    ] {
        let Ok(Float(x)) = parse(s) else {
            panic!("{s}")
        };
        assert_eq!(x.to_bits(), 1 << 63);
    }
    assert_eq!(
        parse("[1.23e2,5e-324]"),
        Ok(Array(vec![Float(123.), Float(f64::from_bits(1))]))
    );
    assert_eq!(
        parse("1844674407370955161.90"),
        Ok(Float(1844674407370955161u64 as f64))
    );
    assert_eq!(
        parse("18446744073709551616.9E-1"),
        Ok(Float(1844674407370955161u64 as f64))
    );
}

#[test]
fn fractional_fit_restarts_after_integer_overflow() {
    let Ok(Float(x)) = parse("18446744073709551616.0e23") else {
        panic!()
    };
    assert_eq!(
        x.to_bits(),
        (18446744073709551610u64 as f64 * 1e23).to_bits()
    );
    assert_ne!(
        x.to_bits(),
        (1844674407370955161u64 as f64 * 1e24).to_bits()
    );
}

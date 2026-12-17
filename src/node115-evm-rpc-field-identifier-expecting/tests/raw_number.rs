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

// MIT. Boundary controls for the combined #115 text parsers.
#[test]
fn calendar_edges() {
    use date::parse_yyyymmdd as parse;
    for (s, y, m, d) in [
        ("+20240229", 2024, 2, 29),
        ("020110101", 2011, 1, 1),
        ("29991231", 2999, 12, 31),
    ] {
        assert_eq!(parse(s).unwrap(), NaiveDate::from_ymd_opt(y, m, d).unwrap());
    }
    for s in ["20101231", "20101234", "29991234", "30000101", "21000229", "20230229"] {
        assert!(parse(s).is_err(), "{s}");
    }
}

#[test]
fn decimal_errors_precede_calendar_errors() {
    for s in ["", " ", "-20200101", "2020-01-01", "20200101 ", "4294967296"] {
        let error = date::parse_yyyymmdd(s).unwrap_err();
        assert!(error.is::<std::num::ParseIntError>(), "{s}");
    }
    let error = date::parse_yyyymmdd("4294967295").unwrap_err();
    assert!(!error.is::<std::num::ParseIntError>());
}

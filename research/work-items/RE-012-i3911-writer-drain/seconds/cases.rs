// Run only this independent JSON test harness. No drain or file I/O.
#[test]
fn delay_numbers() {
    let stats = Delay {
        count: u64::MAX,
        total_seconds: Seconds(-0.0),
        max_seconds: Seconds(f64::from_bits(1)),
    };
    assert_eq!(serde_json::to_string(&stats).unwrap(),
               r#"{"n":18446744073709551615,"total":-0.0,"max":5e-324}"#);
}

#[test]
fn last_finite_and_nonfinite() {
    for sign in [0, 1u64 << 63] {
        let value = |bits| Seconds(f64::from_bits(sign | bits));
        let last = serde_json::to_string(&value(0x7fef_ffff_ffff_ffff)).unwrap();
        assert_eq!(last, if sign == 0 { "1.7976931348623157e+308" }
                         else { "-1.7976931348623157e+308" });
        for bits in [0x7ff0_0000_0000_0000, 0x7ff0_0000_0000_0001, 0x7fff_ffff_ffff_ffff] {
            assert_eq!(serde_json::to_string(&value(bits)).unwrap(), "null");
        }
    }
}

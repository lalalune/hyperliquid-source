use std::{ffi::OsStr, os::unix::ffi::OsStrExt, panic::catch_unwind, process::Command};

#[test]
fn compare_periods() {
    const KEY: &str = "LINER_FLUSH_PERIOD";
    const EXPECT: &str = "NODE115_PERIOD_EXPECT";
    if let Ok(expected) = std::env::var(EXPECT) {
        for cell in [&super::PERIOD, &production::PERIOD] {
            if expected == "panic" {
                assert!(catch_unwind(|| **cell).is_err());
                assert!(catch_unwind(|| **cell).is_err());
            } else {
                let bits = expected.parse::<u64>().unwrap();
                assert_eq!(cell.to_bits(), bits);
                assert_eq!(cell.to_bits(), bits);
            }
        }
        return;
    }
    let check = |input: Option<&[u8]>, result: Option<u64>| {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", "checks::compare_periods", "--nocapture"]);
        child.env_remove(KEY);
        if let Some(bytes) = input {
            child.env(KEY, OsStr::from_bytes(bytes));
        }
        let expected = result.map_or_else(|| "panic".to_owned(), |bits| bits.to_string());
        let out = child.env(EXPECT, &expected).output().unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "{input:?} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        println!("{input:?} -> {expected}");
    };
    check(None, Some(60f64.to_bits()));
    check(Some(b"\xff"), Some(60f64.to_bits()));
    for (text, bits) in [
        ("0", 0),
        ("-0", 1 << 63),
        ("5e-324", 1),
        ("2.225073858507201e-308", (1 << 52) - 1),
        ("2.2250738585072014e-308", 1 << 52),
        ("1.7976931348623157e308", f64::MAX.to_bits()),
        ("+1.25", 1.25f64.to_bits()),
    ] {
        check(Some(text.as_bytes()), Some(bits));
    }
    for text in ["", " 60", "-5e-324", "-1", "inf", "-inf", "NaN", "1e309"] {
        check(Some(text.as_bytes()), None);
    }
}

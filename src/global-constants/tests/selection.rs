use global_constants::{parse_static_config_json, AwsName, StaticConfigParseError, STATIC_CONFIG};
use std::{env, fs, panic::catch_unwind, process::Command};

#[test]
fn ignored_strings_decide_whether_the_default_runs() {
    for doc in [
        r#"{"other":"\uD800"}"#,
        r#"{"other":[{"\udfff":"\uDC00"}]}"#,
        r#"{"other":"\uD800\u0041"}"#,
    ] {
        assert_eq!(
            parse_static_config_json(doc, || AwsName::Ea),
            Ok(AwsName::Ea)
        );
    }
    for doc in [
        r#"{"other":"\u+123"}"#,
        r#"{"other":"\uD80g"}"#,
        r#"{"other":"\u123"}"#,
        r#"{"other":"\q"}"#,
        "{\"other\":\"\n\"}",
        r#"{"aws_name":"\ud800"}"#,
    ] {
        assert!(parse_static_config_json(doc, || panic!("unexpected fallback")).is_err());
    }
    assert_eq!(
        parse_static_config_json(r#"{"other":"\uD800","aws_name":"unknown"}"#, || panic!()),
        Err(StaticConfigParseError::UnknownVariant)
    );
}

// Each process gets a fresh production LazyLock and a private HOME.
#[test]
fn lazy_error_selection() {
    const CASE: &str = "GLOBAL_CONSTANTS_SELECTION_CASE";
    if let Ok(case) = env::var(CASE) {
        let force = || STATIC_CONFIG.aws_name;
        match case.as_str() {
            "default" => assert_eq!(force(), AwsName::NvTestnet),
            "valid" => assert_eq!(force(), AwsName::Ea),
            expected => {
                let failure = catch_unwind(force).unwrap_err();
                let message = failure.downcast_ref::<String>().unwrap();
                assert!(message.contains(expected), "{message}");
                fs::write("cham/aws_name", "Ea").unwrap();
                let second = catch_unwind(force).unwrap_err();
                let text = second
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| second.downcast_ref::<&str>().copied())
                    .unwrap();
                assert!(text.contains("poison"), "{text}");
            }
        }
        return;
    }

    let ignored = br#"{"other":"\uD800"}"#;
    let cases: &[(&[u8], &[u8], &str)] = &[
        (ignored, b"unknown", "VariantNotFound"),
        (ignored, b"unknown\xff", "InvalidData"),
        (ignored, b" Ea\n", "valid"),
        (
            br#"{"other":{"\uDC00":1}} trailing"#,
            b"unknown",
            "VariantNotFound",
        ),
        (br#"{"other":"\u+123"}"#, b"unknown", "default"),
        (br#"{"aws_name":"unknown"}"#, b"\xff", "default"),
        (br#"["unknown"]"#, b"\xff", "default"),
        (b"[]", b"unknown\xff", "InvalidData"),
        (b"{}\xff", b"unknown", "default"),
    ];
    let home = env::temp_dir().join(format!("constants-selection-{}", std::process::id()));
    fs::create_dir(&home).unwrap();
    fs::create_dir_all(home.join("cham/code")).unwrap();
    for &(config, name, expected) in cases {
        fs::write(home.join("cham/code/static_config"), config).unwrap();
        fs::write(home.join("cham/aws_name"), name).unwrap();
        let output = Command::new(env::current_exe().unwrap())
            .args(["--exact", "lazy_error_selection"])
            .current_dir(&home)
            .env("HOME", &home)
            .env(CASE, expected)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "config={config:?} expected={expected}\n{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    fs::remove_dir_all(home).unwrap();
}

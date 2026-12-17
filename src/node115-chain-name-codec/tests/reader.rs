use node115_chain_name_codec::{ChainName, JsonChain};

#[test]
fn position_uses_raw_bytes_and_is_filled_only_once() {
    let first = JsonChain::from("éa").with_reader_position("\r\n  \"é\\u0061\"".as_bytes());
    let JsonChain::Error(error) = first.with_reader_position(b"ignored") else {
        panic!("unexpected success");
    };
    assert_eq!((error.line, error.column), (2, 12));
    assert!(error.message.contains("éa"));
    assert_eq!(
        JsonChain::from("Local").with_reader_position(b"\"Local\""),
        JsonChain::Name(ChainName::Local)
    );
}

#[test]
fn map_key_cursor_distinguishes_peek_from_consumption() {
    use node115_chain_name_codec::{read_plain_chain_key, JsonKeyError};
    let key = read_plain_chain_key(b"{\n \"Testnet\" \t: 99", 1).unwrap();
    assert_eq!(key.result, Ok(ChainName::Testnet));
    assert_eq!(key.cursor, 15);
    let bad = read_plain_chain_key(b"\"Local\"\n ?", 0).unwrap();
    assert_eq!(bad.cursor, 9);
    assert_eq!(
        bad.result,
        Err(JsonKeyError::Syntax {
            code: 6,
            line: 2,
            column: 2
        })
    );
    let control = read_plain_chain_key(b"\"Lo\ncal\"", 0).unwrap();
    assert_eq!(control.cursor, 4);
    assert_eq!(
        control.result,
        Err(JsonKeyError::Syntax {
            code: 16,
            line: 2,
            column: 0
        })
    );
    assert!(read_plain_chain_key(br#""Loc\u0061l":"#, 0).is_none());
    assert!(read_plain_chain_key(b"\"\xff\":", 0).is_none());
    assert!(read_plain_chain_key(b"", 1).is_none());
}

#[test]
fn escaped_key_reports_decoded_bytes_at_raw_position() {
    use node115_chain_name_codec::{read_chain_key, JsonKeyError};
    let key = read_chain_key(br#""L\n\t\"x":0"#, 0).unwrap();
    let Err(JsonKeyError::Unknown(e)) = key.result else {
        panic!()
    };
    assert!(e.message.starts_with("unknown variant `L\n\t\"x`"));
    assert_eq!((key.cursor, e.line, e.column), (10, 1, 10));
    let bad = read_chain_key(b"\"x\\\n", 0).unwrap();
    assert_eq!(bad.cursor, 4);
    assert_eq!(
        bad.result,
        Err(JsonKeyError::Syntax {
            code: 12,
            line: 2,
            column: 0
        })
    );
}

#[test]
fn unicode_chain_selection_and_pair_errors() {
    use node115_chain_name_codec::{read_chain_key, JsonKeyError};
    let key = read_chain_key(br#""Loc\u0061l":0"#, 0).unwrap();
    assert_eq!(key.cursor, 13);
    assert_eq!(key.result, Ok(ChainName::Local));
    let key = read_chain_key(br#""\ud83d\ude80":0"#, 0).unwrap();
    let Err(JsonKeyError::Unknown(e)) = key.result else {
        panic!()
    };
    assert!(e.message.starts_with("unknown variant `🚀`"));
    for (input, cursor, code) in [
        (r#""\uX123""#, 7, 12),
        (r#""\uX1"#, 5, 4),
        (r#""\uDC00""#, 7, 20),
        (r#""\uD800""#, 8, 23),
        (r#""\uD800\n""#, 9, 23),
        (r#""\uD800\u1234""#, 13, 20),
    ] {
        let key = read_chain_key(input.as_bytes(), 0).unwrap();
        assert_eq!(key.cursor, cursor);
        assert_eq!(
            key.result,
            Err(JsonKeyError::Syntax {
                code,
                line: 1,
                column: cursor
            })
        );
    }
}

#[test]
fn chain_value_stops_before_suffix_and_distinguishes_empty_input() {
    use node115_chain_name_codec::{read_chain_value, JsonKeyError};
    let value = read_chain_value(br#"  "Loc\u0061l" :42"#, 0).unwrap();
    assert_eq!((value.cursor, value.result), (14, Ok(ChainName::Local)));
    for (input, code, column) in [("\n ", 5, 1), ("\n x", 10, 2), ("\n \"", 4, 2)] {
        let value = read_chain_value(input.as_bytes(), 0).unwrap();
        assert_eq!(
            value.result,
            Err(JsonKeyError::Syntax {
                code,
                line: 2,
                column
            })
        );
    }
    assert!(read_chain_value(b"", 1).is_none());
    assert!(read_chain_value(b"\"\xff\"", 0).is_none());
}

#[test]
fn unit_payload_commits_mismatch_but_leaves_bad_delimiter_unread() {
    use node115_chain_name_codec::{read_chain_value, JsonKeyError};
    for (tail, cursor, code, line, column) in [
        ("n", 10, 5, 1, 10),
        ("nu\n", 12, 9, 2, 0),
        ("null\n,", 14, 10, 2, 0),
        ("null", 13, 3, 1, 13),
    ] {
        let input = format!("{{\"Local\":{tail}");
        let value = read_chain_value(input.as_bytes(), 0).unwrap();
        assert_eq!(value.cursor, cursor);
        assert_eq!(
            value.result,
            Err(JsonKeyError::Syntax { code, line, column })
        );
    }
    assert!(read_chain_value(br#"{"Local":true}"#, 0).is_none());
}

#[test]
fn depth_check_precedes_object_entry_only() {
    use node115_chain_name_codec::{read_chain_value_with_depth as read, JsonKeyError};
    let data = br#" {"Test\u006eet" : null }!"#;
    assert!(read(data, 0, Some(0)).is_none());
    let exhausted = read(data, 0, Some(1)).unwrap();
    assert_eq!(exhausted.cursor, 1);
    assert_eq!(
        exhausted.result,
        Err(JsonKeyError::Syntax {
            code: 24,
            line: 1,
            column: 2
        })
    );
    let value = read(data, 0, Some(2)).unwrap();
    assert_eq!(
        (value.cursor, value.result),
        (data.len() - 1, Ok(ChainName::Testnet))
    );
    assert_eq!(
        read(br#""Local""#, 0, Some(1)).unwrap().result,
        Ok(ChainName::Local)
    );
}

#[test]
fn invalid_payload_peeks_but_boolean_prefixes_commit() {
    use node115_chain_name_codec::{read_chain_value, JsonKeyError};
    for (tail, cursor, code, line, column) in [
        ("\n?", 10, 10, 2, 1),
        ("}", 9, 10, 1, 10),
        ("fals", 13, 5, 1, 13),
        ("tr\n", 12, 9, 2, 0),
        ("fa}", 12, 9, 1, 12),
    ] {
        let input = format!("{{\"Local\":{tail}");
        let value = read_chain_value(input.as_bytes(), 0).unwrap();
        assert_eq!(value.cursor, cursor);
        assert_eq!(
            value.result,
            Err(JsonKeyError::Syntax { code, line, column })
        );
    }
}

#[test]
fn wrong_type_uses_raw_cursor_and_decoded_string() {
    use node115_chain_name_codec::{read_chain_value_detailed, JsonValueRead};
    for (token, consumed, actual) in [
        ("true!", 4, "boolean `true`"),
        ("false", 5, "boolean `false`"),
        ("[1]", 0, "sequence"),
        ("{}", 0, "map"),
        (r#""\u004cocal""#, 12, "string \"Local\""),
        (r#""a\nb""#, 6, "string \"a\\nb\""),
    ] {
        let head = "{\"Local\":\n ";
        let data = format!("{head}{token}");
        let Some(JsonValueRead::InvalidType { cursor, error }) =
            read_chain_value_detailed(data.as_bytes(), 0, Some(2))
        else {
            panic!("{token}");
        };
        assert_eq!(cursor, head.len() + consumed);
        assert_eq!((error.code, error.line, error.column), (0, 2, consumed + 1));
        assert_eq!(
            &*error.message,
            format!("invalid type: {actual}, expected unit")
        );
    }
}

#[test]
fn wrong_type_string_errors_precede_formatting() {
    use node115_chain_name_codec::{read_chain_value, JsonKeyError};
    let value = read_chain_value(br#"{"Local":"bad\q"}"#, 0).unwrap();
    assert_eq!(value.cursor, 15);
    assert_eq!(
        value.result,
        Err(JsonKeyError::Syntax {
            code: 12,
            line: 1,
            column: 15,
        })
    );
}

#[test]
fn integer_unit_boundaries() {
    use node115_chain_name_codec::{read_chain_value_detailed as read, JsonValueRead};
    for token in ["0", "-1", "-9223372036854775808", "18446744073709551615"] {
        let data = format!("{{\"Mainnet\":{token}!");
        let Some(JsonValueRead::InvalidType { cursor, error }) = read(data.as_bytes(), 0, None)
        else {
            panic!("{token}");
        };
        assert_eq!(cursor, data.len() - 1);
        assert_eq!(
            &*error.message,
            format!("invalid type: integer `{token}`, expected unit")
        );
    }
}

#[test]
fn fraction_peeks_exponent_consumes_and_overflow_stops() {
    use node115_chain_name_codec::{read_chain_value, JsonKeyError};
    let head = "{\"Local\":\n";
    for (token, used, code, column) in [
        ("18446744073709551616.", 21, 5, 21),
        ("18446744073709551616.!", 21, 13, 22),
        ("18446744073709551616.2e-", 24, 5, 24),
        ("18446744073709551616E290", 24, 14, 24),
        ("1.", 2, 5, 2),
        ("1.!", 2, 13, 3),
        ("1.0E-!", 6, 13, 6),
        ("1e+", 3, 5, 3),
        ("2e308!", 5, 14, 5),
        ("1e214748364899", 12, 14, 12),
        ("1e2147483647!", 12, 14, 12),
    ] {
        let data = format!("{head}{token}");
        let value = read_chain_value(data.as_bytes(), 0).unwrap();
        assert_eq!(value.cursor, head.len() + used);
        assert_eq!(
            value.result,
            Err(JsonKeyError::Syntax {
                code,
                line: 2,
                column
            })
        );
    }
}

#[test]
fn finite_unit_diagnostics() {
    use node115_chain_name_codec::{read_chain_value_detailed, JsonValueRead};
    for (token, text) in [
        ("18446744073709551616", "1.8446744073709552e+19"),
        ("18446744073709553669", "1.8446744073709552e+19"),
        ("18446744073709553669.95E-1", "1.8446744073709553e+18"),
        ("-18446744073709551615.0e-9999", "-0.0"),
        ("-0", "-0.0"),
        ("-9223372036854775809", "-9.223372036854776e+18"),
        ("1.2", "1.2"),
        ("1E2", "100.0"),
        ("1e308", "1e+308"),
        ("0e99999999999", "0.0"),
        ("-1e-99999999999", "-0.0"),
        ("0.1e309", "1e+308"),
        ("5e-324", "5e-324"),
        ("1e-5", "0.00001"),
        ("1e-6", "1e-6"),
        ("1e16", "1e+16"),
        ("1e15", "1000000000000000.0"),
        ("-0.1e-2147483647", "-0.0"),
    ] {
        let data = format!("{{\"Local\":\n{token}!");
        let Some(JsonValueRead::InvalidType { cursor, error }) =
            read_chain_value_detailed(data.as_bytes(), 0, None)
        else {
            panic!("{token}")
        };
        assert_eq!(
            (cursor, error.line, error.column),
            (data.len() - 1, 2, token.len())
        );
        assert_eq!(
            &*error.message,
            format!("invalid type: floating point `{text}`, expected unit")
        );
    }
}

#[test]
fn limit_exit_keeps_brace_and_spends_last_depth_unit() {
    use node115_chain_name_codec::{read_next_chain_value, JsonKeyError, JsonValueRead};
    let data = b"\"Local\" {\"Mainnet\":null}\n {}";
    let (mut cursor, mut depth) = (0, Some(2));
    for expected in [ChainName::Local, ChainName::Mainnet] {
        let Some(JsonValueRead::Chain(key)) = read_next_chain_value(data, &mut cursor, &mut depth)
        else {
            panic!()
        };
        assert_eq!(key.result, Ok(expected));
        assert_eq!(depth, Some(2));
    }
    depth = Some(1);
    let Some(JsonValueRead::Chain(key)) = read_next_chain_value(data, &mut cursor, &mut depth)
    else {
        panic!()
    };
    assert_eq!(
        key.result,
        Err(JsonKeyError::Syntax {
            code: 24,
            line: 2,
            column: 2
        })
    );
    assert_eq!((&data[cursor..], depth), (&b"{}"[..], Some(0)));
    assert!(read_next_chain_value(data, &mut cursor, &mut depth).is_none());
}

#[test]
fn chn_map_slot_commits_once() {
    use node115_chain_name_codec::{read_chain_field, ChainFieldRead, JsonValueRead};
    let data = br#""chn" : {"M\u0061innet":null},"chn" ?"#;
    let (mut at, mut depth, mut slot) = (5, Some(2), None);
    assert!(matches!(
        read_chain_field("chn", data, &mut at, &mut depth, &mut slot),
        Some(ChainFieldRead::Value(JsonValueRead::Chain(_)))
    ));
    assert_eq!(
        (slot, depth, data[at]),
        (Some(ChainName::Mainnet), Some(2), b',')
    );
    at += 6;
    assert_eq!(
        read_chain_field("chn", data, &mut at, &mut depth, &mut slot),
        Some(ChainFieldRead::Duplicate("duplicate field `chn`"))
    );
    assert_eq!(&data[at..], b" ?");
    assert_eq!(slot, Some(ChainName::Mainnet));
}

#[test]
fn locus_field_writes_both_result_bytes() {
    use node115_chain_name_codec::locus_field;
    let mut out = [255; 2];
    for (key, tag) in [
        ("chn", 5),
        ("uaR", 7),
        ("uar", 16),
        ("msc", 15),
        ("ctx", 0),
        ("chn\0", 16),
    ] {
        out.fill(255);
        assert_eq!(locus_field(&mut out, key), &[0, tag]);
    }
}

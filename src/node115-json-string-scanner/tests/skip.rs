use node115_json_string_scanner::{Error, scan, skip_string};

#[test]
fn control_stop_differs_from_decoding() {
    for offset in 0..=17 {
        for control in 0..32 {
            let mut input = vec![b'a'; offset + 1];
            input.extend([control, b'"']);
            let mut cursor = 1;
            assert_eq!(skip_string(&input, &mut cursor), Err(Error { code: 16 }));
            assert_eq!(cursor, offset + 1);
            cursor = 1;
            assert_eq!(
                scan(&input, &mut cursor, &mut Vec::new()),
                Err(Error { code: 16 })
            );
            assert_eq!(cursor, offset + 2);
        }
    }
}

#[test]
fn isolated_code_units_and_error_stops() {
    for (input, code, stop) in [
        (&b"\"\xff\\uDC00\\uD800\"tail"[..], 0, 15),
        (br#""\uD800\q""#, 12, 9),
        (br#""\uX123""#, 12, 7),
        (br#""\u123"#, 4, 6),
        (b"\"abc\\", 4, 5),
        (b"\"abc", 4, 4),
        (b"\"\"rest", 0, 2),
    ] {
        let mut cursor = 1;
        let result = skip_string(input, &mut cursor);
        assert_eq!(result.err().map_or(0, |e| e.code), code, "{input:?}");
        assert_eq!(cursor, stop, "{input:?}");
    }
}

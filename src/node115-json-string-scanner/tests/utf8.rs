use node115_json_string_scanner::{Error, Output, TextOutput, scan, scan_utf8};

#[test]
fn preserves_borrowed_and_scratch_backing_for_valid_text() {
    let input = "前\"海🦀\"tail".as_bytes();
    let mut cursor = "前\"".len();
    let mut scratch = Vec::new();
    let out = scan_utf8(input, &mut cursor, &mut scratch).unwrap();
    assert!(matches!(out, TextOutput::Borrowed(s)
        if s == "海🦀" && s.as_ptr() == input["前\"".len()..].as_ptr()));
    assert_eq!(&input[cursor..], b"tail");
    assert!(scratch.is_empty());

    let input = br#"caf\u00e9 \uD83E\uDD80"tail"#;
    let mut cursor = 0;
    let mut scratch = "前".as_bytes().to_vec();
    let out = scan_utf8(input, &mut cursor, &mut scratch).unwrap();
    let TextOutput::Scratch(s) = out else {
        panic!("expected scratch-backed text");
    };
    assert_eq!(s, "前café 🦀");
    let ptr = s.as_ptr();
    assert_eq!(ptr, scratch.as_ptr());
    assert_eq!(&input[cursor..], b"tail");
}

#[test]
fn reports_invalid_utf8_only_after_a_successful_byte_scan() {
    let mut cursor = 0;
    let mut scratch = Vec::new();
    let input = b"a\xff\"tail";
    assert_eq!(
        scan(input, &mut cursor, &mut scratch),
        Ok(Output::Borrowed(b"a\xff"))
    );
    cursor = 0;
    assert_eq!(
        scan_utf8(input, &mut cursor, &mut scratch),
        Err(Error { code: 15 })
    );
    assert_eq!(cursor, 3);
    assert!(scratch.is_empty());

    let input = b"a\xff\\nend\"tail";
    cursor = 0;
    assert_eq!(
        scan_utf8(input, &mut cursor, &mut scratch),
        Err(Error { code: 15 })
    );
    assert_eq!(&input[cursor..], b"tail");
    assert_eq!(scratch, b"a\xff\nend");
}

#[test]
fn preserves_strict_escape_failure_stops() {
    let mut cursor = 0;
    let mut scratch = Vec::new();
    let input = b"a\xff\\q\"tail";
    assert_eq!(
        scan_utf8(input, &mut cursor, &mut scratch),
        Err(Error { code: 12 })
    );
    assert_eq!(&input[cursor..], b"\"tail");
    assert_eq!(scratch, b"a\xff");

    let input = br#"a\uDC00"tail"#;
    let mut cursor = 0;
    scratch.clear();
    assert_eq!(
        scan_utf8(input, &mut cursor, &mut scratch),
        Err(Error { code: 20 })
    );
    assert_eq!(&input[cursor..], b"\"tail");
    assert_eq!(scratch, b"a");
}

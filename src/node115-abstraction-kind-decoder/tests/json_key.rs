use node115_abstraction_kind_decoder::{KeyError, Node115AbstractionKind as Kind};

#[test]
fn delimiter_and_failure_cursor() {
    for (input, result, remaining) in [
        (&b" \t\r\n::"[..], Ok(Kind::Pdi), &b":"[..]),
        (b" \t", Err(KeyError::UnexpectedEnd), b""),
        (b" \x0b:", Err(KeyError::ExpectedColon), b"\x0b:"),
        (b"\xff:", Err(KeyError::ExpectedColon), b"\xff:"),
    ] {
        let mut unread = input;
        assert_eq!(Kind::finish_json_key(b"Pdi", &mut unread), result);
        assert_eq!(unread, remaining);
    }
}

#[test]
fn visitor_error_precedes_delimiter_scan() {
    let mut unread = &b" :value"[..];
    assert_eq!(
        Kind::finish_json_key(b"pdi", &mut unread),
        Err(KeyError::UnknownName)
    );
    assert_eq!(unread, b" :value");
}

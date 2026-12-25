use node115_hip3_disabled_state_codec::{DisabledState, KeyError, Located};

#[test]
fn repair_moves_payload_once_and_preserves_located_box() {
    use std::rc::Rc;
    for line in [0, 1, usize::MAX] {
        let token = Rc::new(());
        let original = Box::new(Located {
            error: KeyError::String(token.clone()),
            line,
            column: 99,
        });
        let addr = std::ptr::from_ref(&*original);
        let mut cursor = 4;
        let err = DisabledState::read_json_key_at(b"x\n {\"ab", &mut cursor, |s| {
            *s = &s[2..];
            Err::<&str, _>(original)
        })
        .unwrap_err();
        assert_eq!(cursor, 7);
        assert_eq!(std::ptr::eq(addr, &*err), line != 0);
        assert_eq!(
            (err.line, err.column),
            if line == 0 { (2, 5) } else { (line, 99) }
        );
        assert_eq!(Rc::strong_count(&token), 2);
        drop(err);
        assert_eq!(Rc::strong_count(&token), 1);
    }
}

#[test]
fn syntax_peeks_but_unknown_stops_at_quote() {
    for (input, end, col) in [
        ("{\r\n\"é\" ?", 7, 4),
        ("{\r\n\"Na\" ?", 8, 6),
        ("{\r\n", 3, 0),
    ] {
        let mut cursor = 1;
        let e = DisabledState::read_json_key_at::<_, ()>(input.as_bytes(), &mut cursor, |s| {
            let name = std::str::from_utf8(&s[..2]).unwrap();
            *s = &s[3..];
            Ok(name)
        })
        .unwrap_err();
        assert_eq!((cursor, e.line, e.column), (end, 2, col));
    }
}

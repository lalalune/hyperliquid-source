use node115_hip3_disabled_state_codec::{DisabledState as D, JsonError as E, UnitError};

#[test]
fn both_forms_stop_at_the_value() {
    for state in [D::Na, D::UserDisabled, D::ValidatorDisabled, D::M] {
        let mut name = Vec::new();
        state.append_json(&mut name);
        let name = String::from_utf8(name).unwrap();
        for text in [format!("@ \n{name}, "), format!("@ {{ {name} : null\r}}, ")] {
            let mut pos = 1;
            let mut depth = Some(255);
            assert_eq!(D::read_json(&text, &mut pos, &mut depth), Ok(state));
            assert_eq!(&text[pos..], ", ");
            assert_eq!(depth, Some(255));
        }
    }
}
#[test]
fn depth_and_errors() {
    let mut depth = Some(1);
    let mut pos = 0;
    assert_eq!(D::read_json(" {", &mut pos, &mut depth), Err(E::DepthLimit));
    assert_eq!((pos, depth), (1, Some(0)));
    for (s, error, tail) in [
        (r#"{"Na":null,"m":null}"#, E::ExpectedEnd, r#","m":null}"#),
        (r#"{"Na":nul! }"#, E::Unit(UnitError::InvalidLiteral), " }"),
        (r#"{"Na":null "#, E::EofObject, ""),
        (r#"{"Na":false}"#, E::Unit(UnitError::OtherType), "false}"),
    ] {
        let mut pos = 0;
        let mut depth = Some(2);
        assert_eq!(D::read_json(s, &mut pos, &mut depth), Err(error));
        assert_eq!(depth, Some(2));
        assert_eq!(&s[pos..], tail);
    }
}
#[test]
fn strict_strings_across_forms() {
    for s in [r#""\u006d""#, r#"{"\u006d":null}"#] {
        let mut pos = 0;
        assert_eq!(D::read_json(s, &mut pos, &mut None), Ok(D::M));
        assert_eq!(pos, s.len());
    }
    let mut depth = Some(2);
    let mut pos = 0;
    let Err(E::Identifier(e)) = D::read_json("{\n\"bad\":null}", &mut pos, &mut depth) else {
        panic!()
    };
    assert_eq!((pos, e.line, e.column, depth), (7, 2, 5, Some(2)));
}

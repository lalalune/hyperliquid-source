#[path = "../raw_string.rs"]
pub mod numbers;
use numbers::{
    parse,
    raw::{visitor::data::Data::*, ParseError::Syntax},
};

#[test]
fn strings_share_array_cursor() {
    assert_eq!(
        parse(r#"["é\uD83D\uDE00",1.5,["\/\t",""]]"#),
        Ok(Array(vec![
            String("é😀".into()),
            Float(1.5),
            Array(vec![String("/\t".into()), String("".into())])
        ]))
    );
}

#[test]
fn escape_failure_positions_are_byte_prefixes() {
    for (s, t, p) in [
        (r#""\u!""#, 4, 5),
        (r#""\u!123""#, 12, 7),
        (r#""\ud800""#, 23, 8),
        (r#""\ud800\t""#, 23, 9),
        (r#""\ud800\u0041""#, 20, 13),
        (r#""\udc00""#, 20, 7),
        ("\"é\n", 16, 4),
        (r#""""x"#, 22, 3),
    ] {
        assert_eq!(parse(s), Err(Syntax(t, p)), "{s:?}");
    }
}

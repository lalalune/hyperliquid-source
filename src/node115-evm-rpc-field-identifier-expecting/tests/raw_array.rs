#[path = "../raw_array.rs"]
pub mod arrays;
use arrays::{
    parse,
    raw::{visitor::data::Data::*, ParseError::Syntax},
};
#[test]
fn separator_and_element_errors_win() {
    for (text, tag, pos) in [
        ("[", 2, 1),
        ("[true, ", 5, 7),
        ("[false, ]", 21, 9),
        ("[null null]", 7, 7),
        ("[tr,]", 9, 4),
        ("[,]", 10, 2),
        ("[]]", 22, 3),
    ] {
        assert_eq!(parse(text), Err(Syntax(tag, pos)), "{text}");
    }
}
#[test]
fn siblings_restore_depth() {
    let pair = format!("{}[] , []{}", "[".repeat(126), "]".repeat(126));
    assert!(parse(&pair).is_ok());
    assert_eq!(parse(&format!("[{pair}]")), Err(Syntax(24, 128)));
    assert_eq!(
        parse("[false, [null],[]]"),
        Ok(Array(vec![Bool(false), Array(vec![Null]), Array(vec![])]))
    );
}

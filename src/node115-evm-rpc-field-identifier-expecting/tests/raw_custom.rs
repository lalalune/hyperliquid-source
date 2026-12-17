#[path = "../raw_custom.rs"]
pub mod custom;
use custom::recover;
#[test]
fn suffix_is_atomic() {
    for suffix in [
        "+1 column 2",
        "1 column 2.",
        "18446744073709551616 column 2",
        "1 column ３",
    ] {
        let input = format!("msg at line {suffix}");
        let m = recover(&input);
        assert_eq!((m.text, m.line, m.column), (input.as_str(), 0, 0));
    }
    let m = recover("é at line 1 column 0 at line 0002 column 18446744073709551615");
    assert_eq!(
        (m.text, m.line, m.column),
        ("é at line 1 column 0", 2, usize::MAX)
    );
}

#[test]
fn owned_record() {
    use custom::Custom;
    assert_eq!(std::mem::size_of::<Custom>(), 40);
    assert_eq!(std::mem::offset_of!(Custom, text), 8);
    assert_eq!(std::mem::offset_of!(Custom, line), 24);
    assert_eq!(std::mem::offset_of!(Custom, column), 32);
    let msg = Custom::from_rendered("bad at line 0 column 7".into());
    assert_eq!((&*msg.text, msg.line, msg.column), ("bad", 0, 7));
}

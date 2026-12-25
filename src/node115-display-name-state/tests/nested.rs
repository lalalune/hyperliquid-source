#[path = "../nested.rs"]
mod nested;
use nested::{NestedReply, set_nested_name};
use std::collections::BTreeMap;

#[test]
fn nested_outputs_and_state() {
    let user = [7; 20];
    let mut other = user;
    other[19] ^= 1;
    let mut names = BTreeMap::from([(user, "old".into()), (other, "taken".into())]);
    for (input, word) in [
        ("é".repeat(50), 0xe2),
        ("é".repeat(50) + "x", 0x158),
        ("é".repeat(51), 0x158),
        ("x".repeat(21), 0xe2),
        ("é".into(), 0xe3),
        ("old".into(), 0xe4),
        ("taken".into(), 0xe4),
    ] {
        let before = names.clone();
        let reply = set_nested_name(&mut names, user, &input);
        assert_eq!((reply.tag(), reply.error_word()), (15, Some(word)));
        if let NestedReply::WrapperLimit(original) = reply {
            assert!(std::ptr::eq(original, input.as_str()));
            assert_eq!(word, 0x158);
        } else {
            assert_ne!(word, 0x158);
        }
        assert_eq!(names, before);
        println!("reply {} {} {word:#x}", input.len(), reply.tag());
    }
    for input in ["é".repeat(10), String::new(), String::new(), "abc".into()] {
        let reply = set_nested_name(&mut names, user, &input);
        assert_eq!((reply.tag(), reply.error_word()), (14, None));
        assert_eq!(names.get(&user), (!input.is_empty()).then_some(&input));
        assert_eq!(names[&other], "taken");
        println!("reply {} {} -", input.len(), reply.tag());
    }
}

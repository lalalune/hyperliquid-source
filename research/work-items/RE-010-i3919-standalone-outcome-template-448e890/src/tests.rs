use super::*;
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    Second,
    Build,
}

thread_local! {
    static FAULT: Cell<Fault> = const { Cell::new(Fault::None) };
}

pub(super) fn fail_build() -> bool {
    FAULT.get() == Fault::Build
}

pub(super) fn before_second() {
    if FAULT.get() == Fault::Second {
        panic!("second side fixture");
    }
}

fn instance(id: &str) -> Instance {
    Instance {
        id: id.into(),
        vars: Variables::new(),
    }
}

fn standalone(left: &str, right: &str) -> Template {
    Template {
        name: "outcome".into(),
        reserved: [0; 3],
        keywords: Variables::new(),
        kind: Kind::Standalone([left.into(), right.into()]),
    }
}

fn single(template: Template) -> Registry<'static> {
    Registry::Small(VecDeque::from([("t".into(), template)]))
}

fn message(map: &Registry<'_>, input: &Instance, expected: &str) {
    let error = resolve(map, input, &0).unwrap_err();
    assert!(matches!(error, Error::Message(text) if text == expected));
}

#[test]
fn wrapped_deque_preserves_side_order() {
    let mut rows = VecDeque::with_capacity(3);
    for key in ["a", "b", "c"] {
        rows.push_back((key.into(), standalone("x", "y")));
    }
    rows.pop_front();
    rows.push_back(("d".into(), standalone("yes", "no")));
    assert!(!rows.as_slices().1.is_empty());
    let (built, sides, extra) = resolve(&Registry::Small(rows), &instance("d"), &1).unwrap();
    assert_eq!(built, ["template:d", ""]);
    assert_eq!(sides, ["template:yes", "template:no"]);
    assert_eq!(extra, None);
}

#[test]
fn leaf_lookup_uses_the_returned_index() {
    let leaf = Leaf {
        keys: vec!["a".into(), "b".into()],
        values: vec![standalone("old", "pair"), standalone("", "β")],
    };
    let map = Registry::Tree(Some((&leaf, 0)), 2);
    let (_, sides, _) = resolve(&map, &instance("b"), &0).unwrap();
    assert_eq!(sides, ["template:", "template:β"]);
    message(&map, &instance("c"), "invalid template id");
}

#[test]
fn missing_id_in_both_representations() {
    let input = instance("missing");
    for map in [
        Registry::Tree(None, 0),
        Registry::Small(VecDeque::new()),
        single(standalone("a", "b")),
    ] {
        message(&map, &input, "invalid template id");
    }
}

#[test]
fn other_kinds_precede_validation() {
    for kind in [Kind::Named, Kind::Question] {
        let mut t = standalone("a", "b");
        t.kind = kind;
        t.name = "x".repeat(71);
        message(
            &single(t),
            &instance("t"),
            "template is not a standalone outcome template",
        );
    }
}

#[test]
fn keyword_error_precedes_length_error() {
    let mut input = instance("t");
    input.vars.push_back(("x".into(), "1".into()));
    message(
        &single(standalone("elevenbytes", "no")),
        &input,
        "template keywords do not match",
    );
}

#[test]
fn byte_length_limits_and_error_propagation() {
    let mut t = standalone("1234567890", "abc");
    t.name = "n".repeat(70);
    assert!(resolve(&single(t), &instance("t"), &0).is_ok());
    let mut long = standalone("a", "b");
    long.name = "n".repeat(71);
    message(&single(long), &instance("t"), "name too long");
    for t in [standalone("12345678901", "b"), standalone("a", "éééééé")] {
        message(&single(t), &instance("t"), "side name too long");
    }
}

#[test]
fn validation_can_expand_but_prefixes_keep_placeholders() {
    let mut t = standalone("{a}", "{b}");
    let mut input = instance("t");
    for (key, value) in [("a", "one"), ("b", "two")] {
        input.vars.push_back((key.into(), value.into()));
        t.keywords.push_back((key.into(), String::new()));
    }
    let (built, names, _) = resolve(&single(t), &input, &0).unwrap();
    assert_eq!(built, ["template:t", "one|two"]);
    assert_eq!(names, ["template:{a}", "template:{b}"]);
}

fn unwind_at(fault: Fault, expected: &str) {
    let map = single(standalone("a", "b"));
    let input = instance("t");
    FAULT.set(fault);
    let result = std::panic::catch_unwind(|| resolve(&map, &input, &0));
    FAULT.set(Fault::None);
    let panic = result.unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&expected));
    assert!(resolve(&map, &input, &0).is_ok());
}

#[test]
fn unwind_after_first_string() {
    unwind_at(Fault::Second, "second side fixture");
}

#[test]
fn unwind_with_complete_pair() {
    unwind_at(Fault::Build, "build fixture");
}

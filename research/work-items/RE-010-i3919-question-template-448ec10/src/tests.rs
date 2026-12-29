use super::*;
use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Fault {
    None,
    Check,
    Search,
    Tree,
    ErrorDrop,
    Validate,
    TemplateDrop,
    BadIndex,
    Replace,
}

thread_local! {
    static FAULT: Cell<Fault> = const { Cell::new(Fault::None) };
    static DROPS: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn at(site: Fault) {
    if FAULT.get() == site {
        FAULT.set(Fault::None);
        std::panic::panic_any(site);
    }
}

pub(super) fn bad_index() -> bool {
    FAULT.get() == Fault::BadIndex
}

pub(super) fn skip_duplicate_check() -> bool {
    matches!(
        FAULT.get(),
        Fault::Replace | Fault::BadIndex | Fault::Search
    )
}

// Test-only ownership probe. The emitted object uses normal drop glue.
impl Drop for Template {
    fn drop(&mut self) {
        DROPS.set(DROPS.get() + 1);
        if std::thread::panicking() && std::env::var_os("REGISTER_DOUBLE_PANIC").is_some() {
            panic!("cleanup fixture");
        }
        at(Fault::TemplateDrop);
    }
}

fn template(kind: Kind) -> Template {
    Template {
        name: "question".into(),
        description: String::new(),
        keywords: Variables::new(),
        kind,
    }
}

fn sides(a: &str, b: &str) -> Template {
    template(Kind::Standalone([a.into(), b.into()]))
}

fn child() -> Template {
    template(Kind::Named("q".into()))
}

fn small() -> Registry {
    Registry::Small(VecDeque::new())
}

fn message(map: &mut Registry, id: &str, t: Template, expected: &str) {
    let before = DROPS.get();
    let err = register(map, id.into(), t).unwrap_err();
    assert!(matches!(err, Error::Message(text) if expected == text));
    assert_eq!(DROPS.get(), before + 1);
}

#[test]
fn side_byte_boundaries_in_both_positions() {
    let mut map = small();
    for invalid in ["", &"a".repeat(92), &"é".repeat(46)] {
        for t in [sides(invalid, "x"), sides("x", invalid)] {
            message(&mut map, "s", t, "invalid template side name");
        }
    }
    let long = "é".repeat(45) + "a";
    register(&mut map, "s".into(), sides("x", &long)).unwrap();
    register(&mut map, "b".into(), sides(&long, "y")).unwrap();
    let stored = lookup(&map, &"s".into()).unwrap();
    assert!(matches!(&stored.kind, Kind::Standalone(pair) if pair == &["x", &long]));
}

#[test]
fn prefix_arithmetic_saturates_at_machine_boundary() {
    for len in [
        0,
        1,
        91,
        92,
        usize::MAX - 10,
        usize::MAX - 9,
        usize::MAX - 8,
        usize::MAX,
    ] {
        assert_eq!(prefixed_len(len), len.saturating_add(9));
    }
}

#[test]
fn duplicate_precedes_side_and_parent_checks() {
    for mut map in [small(), Registry::Tree(None, 0)] {
        register(&mut map, "s".into(), template(Kind::Question)).unwrap();
        for t in [sides("", ""), child()] {
            message(&mut map, "s", t, "template already registered");
        }
        assert!(matches!(
            lookup(&map, &"s".into()).unwrap().kind,
            Kind::Question
        ));
    }
}

#[test]
fn registry_limit_propagates_before_validation() {
    let mut map = Registry::Tree(None, 9_999);
    register(&mut map, "last".into(), template(Kind::Question)).unwrap();
    message(&mut map, "next", child(), "limit exceeded");
}

#[test]
fn unused_keyword_error_and_placeholder_success() {
    let mut map = small();
    for mut t in [template(Kind::Question), sides("yes", "no")] {
        t.keywords.push_back(("a".into(), String::new()));
        message(&mut map, "q", t, "unused template keyword");
    }
    let mut t = sides("yes", "{a}");
    t.keywords.push_back(("a".into(), String::new()));
    register(&mut map, "q".into(), t).unwrap();
}

#[test]
fn missing_parent_in_empty_and_populated_maps() {
    for mut map in [small(), Registry::Tree(None, 0)] {
        message(&mut map, "", child(), "invalid template id");
        register(&mut map, "other".into(), template(Kind::Question)).unwrap();
        message(&mut map, "n", child(), "invalid template id");
    }
}

#[test]
fn deque_out_of_bounds_hit_is_a_miss() {
    let mut map = small();
    register(&mut map, "q".into(), template(Kind::Question)).unwrap();
    FAULT.set(Fault::BadIndex);
    message(&mut map, "n", child(), "invalid template id");
    FAULT.set(Fault::None);
}

#[test]
fn parent_must_be_question_before_keyword_check() {
    for parent in [sides("a", "b"), child()] {
        let mut map = Registry::Small(VecDeque::from([("q".into(), parent)]));
        let mut t = child();
        t.keywords.push_back(("unused".into(), String::new()));
        message(
            &mut map,
            "n",
            t,
            "parent template is not a question template",
        );
    }
}

#[test]
fn wrapped_deque_and_nonzero_tree_index() {
    let mut rows = VecDeque::with_capacity(3);
    for id in ["a", "b", "c"] {
        rows.push_back((id.into(), sides("yes", "no")));
    }
    rows.pop_front();
    rows.push_back(("q".into(), template(Kind::Question)));
    assert!(!rows.as_slices().1.is_empty());
    let mut tree = Registry::Tree(None, 0);
    register(&mut tree, "b".into(), sides("yes", "no")).unwrap();
    register(&mut tree, "q".into(), template(Kind::Question)).unwrap();
    for mut map in [Registry::Small(rows), tree] {
        register(&mut map, "n".into(), child()).unwrap();
        assert!(matches!(&lookup(&map, &"n".into()).unwrap().kind, Kind::Named(id) if id == "q"));
    }
}

#[test]
fn returned_old_template_is_dropped() {
    for mut map in [small(), Registry::Tree(None, 0)] {
        register(&mut map, "q".into(), sides("old", "pair")).unwrap();
        let before = DROPS.get();
        // Force the defensive Some(old) path past the duplicate check.
        FAULT.set(Fault::Replace);
        register(&mut map, "q".into(), template(Kind::Question)).unwrap();
        FAULT.set(Fault::None);
        assert_eq!(DROPS.get(), before + 1);
        assert!(matches!(
            lookup(&map, &"q".into()).unwrap().kind,
            Kind::Question
        ));
    }
}

#[test]
fn unwinding_drops_input_once_and_preserves_map() {
    for fault in [
        Fault::Check,
        Fault::Tree,
        Fault::Search,
        Fault::Validate,
        Fault::ErrorDrop,
        Fault::TemplateDrop,
    ] {
        let mut map = if fault == Fault::Tree {
            Registry::Tree(None, 0)
        } else {
            small()
        };
        register(&mut map, "q".into(), template(Kind::Question)).unwrap();
        let input = if fault == Fault::TemplateDrop {
            sides("", "")
        } else {
            child()
        };
        let before = DROPS.get();
        FAULT.set(fault);
        // Exercise both the zero-capacity and allocated ID cleanup paths.
        let id = if fault == Fault::Tree { "" } else { "n" };
        let result = catch_unwind(AssertUnwindSafe(|| register(&mut map, id.into(), input)));
        assert_eq!(result.unwrap_err().downcast_ref::<Fault>(), Some(&fault));
        assert_eq!(DROPS.get(), before + 1);
        register(&mut map, "n".into(), child()).unwrap();
    }
}

#[test]
fn panic_in_cleanup_aborts_test_child() {
    use std::os::unix::process::ExitStatusExt;
    if std::env::var_os("REGISTER_DOUBLE_PANIC").is_some() {
        FAULT.set(Fault::Validate);
        let _ = register(&mut small(), "id".into(), template(Kind::Question));
        unreachable!();
    }
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::panic_in_cleanup_aborts_test_child",
            "--nocapture",
        ])
        .env("REGISTER_DOUBLE_PANIC", "1")
        .output()
        .unwrap();
    assert_eq!(child.status.signal(), Some(6));
    assert!(String::from_utf8_lossy(&child.stderr).contains("panic in a destructor during cleanup"));
}

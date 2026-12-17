//! Target-grounded boundary and adversarial tests for node #115
//! fresh Unix reverse path components (`RE-012-reverse-path-components-115`, `#3906`).

#[path = "../src/body.rs"]
mod body;

use node115_reverse_path_components::{Component, Reverse};

fn collect_back(path: &[u8]) -> Vec<Component<'_>> {
    let mut iter = Reverse::new(path);
    let mut out = Vec::new();
    while let Some(c) = iter.next_back() {
        out.push(c);
    }
    // Exhausted iterator stays None
    assert_eq!(iter.next_back(), None);
    assert_eq!(iter.remaining(), b"");
    out
}

#[test]
fn empty_root_and_current_edge_cases() {
    assert_eq!(collect_back(b""), vec![]);
    assert_eq!(collect_back(b"/"), vec![Component::Root]);
    assert_eq!(collect_back(b"///"), vec![Component::Root]);
    assert_eq!(collect_back(b"."), vec![Component::Current]);
    assert_eq!(collect_back(b"./"), vec![Component::Current]);
    assert_eq!(collect_back(b"././."), vec![Component::Current]);
    assert_eq!(collect_back(b".."), vec![Component::Parent]);
}

#[test]
fn collapses_slashes_and_interior_dots_while_preserving_root_and_parents() {
    assert_eq!(
        collect_back(b"/var//hl/./data/../state/"),
        vec![
            Component::Normal(b"state"),
            Component::Parent,
            Component::Normal(b"data"),
            Component::Normal(b"hl"),
            Component::Normal(b"var"),
            Component::Root,
        ]
    );
    assert_eq!(
        collect_back(b"./a/./b/"),
        vec![
            Component::Normal(b"b"),
            Component::Normal(b"a"),
            Component::Current,
        ]
    );
    // Leading "..foo" or ".hidden" is a normal component, not Current
    assert_eq!(
        collect_back(b".hidden/..foo"),
        vec![Component::Normal(b"..foo"), Component::Normal(b".hidden")]
    );
}

#[test]
fn remaining_view_strips_trailing_slashes_and_dots_without_mutating_state() {
    let mut iter = Reverse::new(b"/a/b/././");
    assert_eq!(iter.remaining(), b"/a/b");
    assert_eq!(iter.next_back(), Some(Component::Normal(b"b")));
    assert_eq!(iter.remaining(), b"/a");
    assert_eq!(iter.next_back(), Some(Component::Normal(b"a")));
    assert_eq!(iter.remaining(), b"/");
    assert_eq!(iter.next_back(), Some(Component::Root));
    assert_eq!(iter.remaining(), b"");
}

#[test]
fn body_view_keeps_interior_syntax_and_does_not_recreate_prefixes() {
    let raw = b"//./../.x//./a/./";
    let mut iter = body::Body::new(raw);
    assert_eq!(iter.remaining(), b"../.x//./a");
    assert_eq!(iter.remaining().as_ptr(), raw[4..].as_ptr());
    assert_eq!(iter.next_back(), Some(Component::Normal(b"a")));
    assert_eq!(iter.remaining(), b"../.x");
    assert_eq!(iter.next_back(), Some(Component::Normal(b".x")));
    assert_eq!(iter.next_back(), Some(Component::Parent));
    assert_eq!(iter.next_back(), None);
    assert_eq!(iter.next_back(), None);
}

#[test]
fn skipped_body_view_retains_end_pointer_until_consumed() {
    for raw in [b"".as_slice(), b"/", b".", b"./", b"//./."] {
        let mut iter = body::Body::new(raw);
        assert!(iter.remaining().is_empty());
        assert_eq!(iter.remaining().as_ptr(), raw[raw.len()..].as_ptr());
        assert_eq!(iter.next_back(), None);
        assert_eq!(iter.remaining().as_ptr(), raw.as_ptr());
    }
}

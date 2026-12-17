//! Node #115 boundary and adversarial tests for `node115-db-hub-byte-key`
//! (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_db_hub_byte_key::{LayoutError, Lookup, Node, lookup};

#[test]
fn rejects_invalid_node_layouts_with_exact_error_precedence() {
    // ValueCount mismatch checked before ChildCount/UnsortedKeys.
    assert_eq!(
        Node::new(&[1, 2], &[b"a"], &[None, None]).unwrap_err(),
        LayoutError::ValueCount
    );
    // ChildCount must be keys.len() + 1.
    assert_eq!(
        Node::new(&[1, 2], &[b"a", b"b"], &[None, None]).unwrap_err(),
        LayoutError::ChildCount
    );
    // Duplicate and descending keys rejected as UnsortedKeys.
    assert_eq!(
        Node::new(&[5, 5], &[b"a", b"b"], &[None, None, None]).unwrap_err(),
        LayoutError::UnsortedKeys
    );
    assert_eq!(
        Node::new(&[9, 2], &[b"a", b"b"], &[None, None, None]).unwrap_err(),
        LayoutError::UnsortedKeys
    );
}

#[test]
fn lookup_masks_query_to_low_byte_and_honors_zero_height_and_multi_level_descent() {
    assert_eq!(lookup(None, 0, 0), Lookup::Missing);
    assert_eq!(lookup(None, 5, 0x1234_5678), Lookup::Missing);

    let left = Node::new(&[0, 1], &[b"k0", b"k1"], &[None, None, None]).unwrap();
    let mid = Node::new(&[10, 20], &[b"k10", b"k20"], &[None, None, None]).unwrap();
    let right = Node::new(&[250, 255], &[b"k250", b"k255"], &[None, None, None]).unwrap();
    let children = [Some(&left), Some(&mid), Some(&right)];
    let root = Node::new(&[5, 100], &[b"r5", b"r100"], &children).unwrap();

    // Only the low byte of query participates in comparison (0xdead_be05 -> 5).
    assert_eq!(
        lookup(Some(&root), 0, 0xdead_be05),
        Lookup::Found {
            value: b"r5",
            value_index: 0,
            nodes_visited: 1,
        }
    );

    // Height 0 stops at root even when matching child exists.
    assert_eq!(lookup(Some(&root), 0, 10), Lookup::Missing);

    // Height 1 descends into left/mid/right children and reports nodes_visited = 2.
    assert_eq!(
        lookup(Some(&root), 1, 0),
        Lookup::Found {
            value: b"k0",
            value_index: 0,
            nodes_visited: 2,
        }
    );
    assert_eq!(
        lookup(Some(&root), 1, 0x100 + 20),
        Lookup::Found {
            value: b"k20",
            value_index: 1,
            nodes_visited: 2,
        }
    );
    assert_eq!(
        lookup(Some(&root), 1, 255),
        Lookup::Found {
            value: b"k255",
            value_index: 1,
            nodes_visited: 2,
        }
    );
    // Missing leaf key with excess height returns Missing safely (None child stops descent).
    assert_eq!(lookup(Some(&root), 10, 99), Lookup::Missing);
}

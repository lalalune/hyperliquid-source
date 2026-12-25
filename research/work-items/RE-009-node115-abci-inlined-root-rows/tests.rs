use super::*;
use std::cell::RefCell;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    Create,
    Visit,
}

#[derive(Default)]
struct Sink {
    events: Vec<(Operation, usize, usize)>,
    fail: Option<usize>,
}

thread_local! {
    static SINK: RefCell<Sink> = RefCell::default();
}

pub(super) fn init(id: usize, data: *const ()) -> Node {
    SINK.with_borrow_mut(|s| s.events.push((Operation::Create, id, data as usize)));
    Node::Children(Vec::new())
}

pub(super) fn apply(id: usize, data: *const (), out: &mut Node) -> Status {
    SINK.with_borrow_mut(|s| {
        let Node::Children(rows) = out else { panic!() };
        rows.push(None);
        s.events.push((Operation::Visit, id, data as usize));
        if s.fail == Some(id) {
            Err(Error::NotLeaf)
        } else {
            Ok(())
        }
    })
}

fn check<T: Default>(erase: fn(&T) -> &dyn Visit, size: usize, fields: &[(usize, usize)]) {
    assert_eq!((size_of::<T>(), align_of::<T>()), (size, 8));
    let owner = T::default();
    let base = (&raw const owner) as usize;
    let row = erase(&owner);
    let mut out = row.children();
    let Node::Children(slots) = &out else {
        panic!()
    };
    assert_eq!(slots.len(), fields.len());
    assert!(slots.iter().all(Option::is_none));
    for n in [fields.len() - 1, fields.len() + 1] {
        let mut wrong = Node::Children((0..n).map(|_| None).collect());
        assert_eq!(row.visit(&mut wrong), Err(Error::ChildCount));
    }
    assert_eq!(row.visit(&mut 0u64.children()), Err(Error::NotChildren));
    assert!(SINK.take().events.is_empty());
    let expected: Vec<_> = fields
        .iter()
        .map(|&(id, off)| (Operation::Visit, id, base + off))
        .collect();
    row.visit(&mut out).unwrap();
    let initial: Vec<_> = expected
        .iter()
        .flat_map(|&(op, id, p)| [(Operation::Create, id, p), (op, id, p)])
        .collect();
    assert_eq!(SINK.take().events, initial);
    row.visit(&mut out).unwrap();
    assert_eq!(SINK.take().events, expected);
    let id = fields[fields.len() / 2].0;
    let end = fields.iter().position(|x| x.0 == id).unwrap();
    SINK.with_borrow_mut(|s| s.fail = Some(id));
    assert_eq!(row.visit(&mut out), Err(Error::NotLeaf));
    assert_eq!(SINK.take().events, expected[..=end]);
    let Node::Children(slots) = &out else {
        panic!()
    };
    for (i, slot) in slots.iter().enumerate() {
        let Some(Node::Children(items)) = slot else {
            panic!()
        };
        assert_eq!(items.len(), if i <= end { 3 } else { 2 });
    }
}

#[test]
fn token_fields() {
    check(
        token_info,
        344,
        &[
            (1, 322),
            (2, 48),
            (3, 80),
            (4, 288),
            (5, 240),
            (6, 248),
            (7, 300),
            (8, 104),
            (9, 0),
            (10, 256),
            (11, 280),
            (12, 16),
            (13, 128),
        ],
    );
}

#[test]
fn user_fields() {
    check(
        user_state,
        64,
        &[
            (14, 0),
            (15, 8),
            (16, 16),
            (16, 24),
            (17, 48),
            (15, 32),
            (18, 62),
            (15, 40),
            (19, 60),
            (20, 61),
        ],
    );
}

#[test]
fn action_fields() {
    check(
        action75,
        184,
        &[
            (21, 128),
            (22, 181),
            (23, 0),
            (24, 24),
            (23, 48),
            (23, 72),
            (25, 180),
            (26, 176),
            (27, 160),
            (28, 96),
            (29, 168),
        ],
    );
}

#[test]
fn vault_fields() {
    check(
        vault,
        184,
        &[
            (30, 32),
            (30, 56),
            (31, 128),
            (32, 140),
            (32, 160),
            (33, 80),
            (34, 112),
            (35, 180),
            (36, 120),
            (35, 181),
            (37, 0),
            (35, 182),
            (38, 183),
        ],
    );
}

#[test]
fn book_fields() {
    check(
        book_order,
        272,
        &[
            (39, 0),
            (39, 16),
            (35, 268),
            (40, 224),
            (40, 232),
            (41, 216),
            (32, 248),
            (42, 269),
            (43, 32),
            (44, 240),
        ],
    );
}

#[test]
fn clearinghouse_fields() {
    check(
        clearinghouse,
        1296,
        &[
            (45, 0),
            (46, 96),
            (47, 328),
            (48, 1192),
            (49, 1200),
            (35, 1288),
            (49, 1208),
            (50, 1216),
            (51, 760),
            (52, 1224),
            (53, 792),
            (54, 1289),
            (31, 1264),
            (31, 1276),
            (55, 1248),
            (53, 824),
            (53, 856),
            (56, 888),
            (49, 1256),
        ],
    );
}

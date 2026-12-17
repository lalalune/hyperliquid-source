#[path = "../../../src/info-api/src/subaccounts.rs"]
mod subaccounts;
use std::{cell::RefCell, rc::Rc};
use subaccounts::*;

#[derive(Debug, PartialEq, Eq)]
struct Value {
    id: (u8, char),
    drops: Rc<RefCell<Vec<(u8, char)>>>,
}
impl Drop for Value {
    fn drop(&mut self) {
        self.drops.borrow_mut().push(self.id);
    }
}
struct Backend {
    source: Option<Vec<SourceRow>>,
    events: RefCell<Vec<String>>,
    drops: Rc<RefCell<Vec<(u8, char)>>>,
    fail_context: bool,
    panic_at: Option<(u8, char)>,
}
impl Backend {
    fn new(source: Option<Vec<SourceRow>>) -> Self {
        Self {
            source,
            events: RefCell::new(vec![]),
            drops: Rc::default(),
            fail_context: false,
            panic_at: None,
        }
    }
    fn value(&self, user: &Address, kind: char) -> Value {
        self.events.borrow_mut().push(format!("{kind}:{}", user[0]));
        assert_ne!(self.panic_at, Some((user[0], kind)), "test helper unwind");
        Value {
            id: (user[0], kind),
            drops: self.drops.clone(),
        }
    }
}
impl Snapshot for Backend {
    type Context = u64;
    type Error = [u8; 3];
    type Clearinghouse = Value;
    type Spot = Value;
    fn select_context(&self, name: &str) -> Result<u64, Self::Error> {
        self.events
            .borrow_mut()
            .push(format!("context:{}", name.len()));
        if self.fail_context {
            Err([7, 4, 9])
        } else {
            Ok(0x12345678)
        }
    }
    fn rows(&self, user: &Address) -> Option<&[SourceRow]> {
        assert_eq!(*user, [99; 20]);
        self.events.borrow_mut().push("lookup:99".into());
        self.source.as_deref()
    }
    fn clearinghouse(&self, context: &u64, user: &Address) -> Value {
        assert_eq!(*context, 0x12345678);
        self.value(user, 'c')
    }
    fn spot(&self, user: &Address, mode: bool) -> Value {
        assert!(mode);
        self.value(user, 's')
    }
}
fn request(name: String) -> Request {
    Request {
        context_name: name,
        user: [99; 20],
    }
}
fn source(id: u8, name: &str) -> SourceRow {
    SourceRow {
        name: name.into(),
        sub_account_user: [id; 20],
        master: [id + 50; 20],
    }
}

#[test]
fn byte_bound_before_any_lookup() {
    for n in [0, 99, 100, 101, 1024] {
        let b = Backend::new(None);
        let result = read(&b, request("x".repeat(n)));
        if n > 100 {
            assert_eq!(result, Err(ReadError::ContextNameTooLong));
            assert!(b.events.borrow().is_empty());
        } else {
            assert_eq!(result, Ok(None));
            assert_eq!(
                *b.events.borrow(),
                [format!("context:{n}"), "lookup:99".into()]
            );
        }
    }
    for (text, accepted) in [("é".repeat(50), true), ("é".repeat(51), false)] {
        let b = Backend::new(None);
        assert_eq!(read(&b, request(text)).is_ok(), accepted);
    }
}

#[test]
fn selector_error_precedes_missing_or_present_rows() {
    for rows in [None, Some(vec![]), Some(vec![source(1, "ignored")])] {
        let mut b = Backend::new(rows);
        b.fail_context = true;
        assert_eq!(
            read(&b, request("dex".into())),
            Err(ReadError::Context([7, 4, 9]))
        );
        assert_eq!(*b.events.borrow(), ["context:3"]);
    }
}

#[test]
fn absent_and_present_empty_are_distinct() {
    for (rows, expected) in [(None, None), (Some(vec![]), Some(vec![]))] {
        let b = Backend::new(rows);
        assert_eq!(read(&b, request(String::new())), Ok(expected));
        assert_eq!(*b.events.borrow(), ["context:0", "lookup:99"]);
    }
}

#[test]
fn ordered_deep_copy_and_helper_arguments() {
    // Source names are not limited to the request selector's 100-byte bound.
    let mut b = Backend::new(Some(vec![
        source(3, &"z".repeat(101)),
        source(1, ""),
        source(3, "é\n"),
    ]));
    let rows = read(&b, request("dex".into())).unwrap().unwrap();
    assert_eq!(
        *b.events.borrow(),
        [
            "context:3",
            "lookup:99",
            "c:3",
            "s:3",
            "c:1",
            "s:1",
            "c:3",
            "s:3"
        ]
    );
    for (row, original) in rows.iter().zip(b.source.as_ref().unwrap()) {
        assert_eq!(row.name, original.name);
        assert_eq!(row.sub_account_user, original.sub_account_user);
        assert_eq!(row.master, original.master);
        assert_eq!(
            row.clearinghouse_state.id,
            (original.sub_account_user[0], 'c')
        );
        assert_eq!(row.spot_state.id, (original.sub_account_user[0], 's'));
        if !row.name.is_empty() {
            assert_ne!(row.name.as_ptr(), original.name.as_ptr());
        }
    }
    b.source.as_mut().unwrap()[0].name.clear();
    assert_eq!(rows[0].name.len(), 101);
    assert!(b.drops.borrow().is_empty());
    drop(rows);
    assert_eq!(b.drops.borrow().len(), 6);
}

#[test]
fn unwind_discards_partial_row_and_completed_prefix() {
    for (kind, expected) in [
        ('c', vec![(1, 'c'), (1, 's')]),
        ('s', vec![(1, 'c'), (1, 's'), (2, 'c')]),
    ] {
        let mut b = Backend::new(Some(vec![
            source(1, "one"),
            source(2, "two"),
            source(3, "three"),
        ]));
        b.panic_at = Some((2, kind));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(
                &b,
                request(String::new())
            )))
            .is_err()
        );
        let mut actual = b.drops.borrow().clone();
        actual.sort();
        assert_eq!(actual, expected);
        assert!(!b.events.borrow().iter().any(|e| e == "c:3" || e == "s:3"));
        assert_eq!(b.source.as_ref().unwrap()[1].name, "two");
    }
}

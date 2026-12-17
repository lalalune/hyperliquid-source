use node115_abci::state::{SnapshotPublisher, publish_snapshot};
use std::cell::RefCell;
use std::rc::Rc;

type Log = Rc<RefCell<Vec<&'static str>>>;

#[derive(Debug)]
struct Token(Log, &'static str);
impl Drop for Token {
    fn drop(&mut self) {
        self.0.borrow_mut().push(self.1);
    }
}

#[derive(Default)]
struct Store {
    log: Log,
    height: u64,
    fail_prepare: bool,
    fail_link: bool,
    panic_report: bool,
}
impl SnapshotPublisher for Store {
    type Error = Token;
    type Filename = String;
    type First = Token;
    type Second = Token;
    fn height(&self) -> u64 {
        self.log.borrow_mut().push("height");
        self.height
    }
    fn periodic(&self, height: u64) -> (String, String) {
        assert_eq!(height, self.height);
        self.log.borrow_mut().push("periodic");
        ("periodic.rmp".into(), "dir".into())
    }
    fn path(&self, parts: &[&str; 1]) -> String {
        assert_eq!(parts, &["abci_state"]);
        self.log.borrow_mut().push("path");
        "current".into()
    }
    fn write(&self, periodic: &String) -> (Token, Token) {
        assert_eq!(periodic, "periodic.rmp");
        self.log.borrow_mut().push("write");
        (
            Token(self.log.clone(), "first"),
            Token(self.log.clone(), "second"),
        )
    }
    fn prepare(&self, directory: &str) -> Result<(), Token> {
        assert_eq!(directory, "dir");
        self.log.borrow_mut().push("prepare");
        if self.fail_prepare {
            return Err(Token(self.log.clone(), "prepare error"));
        }
        Ok(())
    }
    fn link(&self, periodic: &str, destination: &str) -> Result<(), Token> {
        assert_eq!((periodic, destination), ("periodic.rmp", "current"));
        self.log.borrow_mut().push("link");
        if self.fail_link {
            return Err(Token(self.log.clone(), "link error"));
        }
        Ok(())
    }
    fn linked(&self, description: &&str, periodic: &String, destination: &String, height: &u64) {
        assert_eq!(*description, "checkpoint");
        assert_eq!(periodic, "periodic.rmp");
        assert_eq!(destination, "current");
        assert_eq!(*height, self.height);
        self.log.borrow_mut().push("report");
        assert!(!self.panic_report, "report failed");
    }
}

#[test]
fn both_outputs_survive_the_report_even_when_link_fails() {
    for height in [0, u64::MAX] {
        for fail_link in [false, true] {
            let store = Store {
                height,
                fail_link,
                ..Store::default()
            };
            let result = publish_snapshot(&store, "checkpoint");
            let mut events = vec!["height", "periodic", "path", "write", "prepare", "link"];
            if fail_link {
                events.push("link error");
            }
            events.push("report");
            assert_eq!(*store.log.borrow(), events);
            drop(result);
            events.extend(["first", "second"]);
            assert_eq!(*store.log.borrow(), events);
        }
    }
}

#[test]
fn failed_preparation_stops_publication_and_unwinds_both_outputs() {
    let store = Store {
        fail_prepare: true,
        ..Store::default()
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        publish_snapshot(&store, "checkpoint")
    }));
    assert!(result.is_err());
    assert_eq!(
        *store.log.borrow(),
        [
            "height",
            "periodic",
            "path",
            "write",
            "prepare",
            "prepare error",
            "second",
            "first"
        ]
    );
}

#[test]
fn panic_reporting_after_failed_link_unwinds_in_reverse_order() {
    let store = Store {
        fail_link: true,
        panic_report: true,
        ..Store::default()
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        publish_snapshot(&store, "checkpoint")
    }));
    assert!(result.is_err());
    assert_eq!(
        *store.log.borrow(),
        [
            "height",
            "periodic",
            "path",
            "write",
            "prepare",
            "link",
            "link error",
            "report",
            "second",
            "first"
        ]
    );
}

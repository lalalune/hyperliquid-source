#![forbid(unsafe_code)]
use std::{cell::RefCell, fs, io, panic, path::Path};

thread_local! {
    static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

struct Watch(&'static str);
impl Drop for Watch {
    fn drop(&mut self) {
        EVENTS.with_borrow_mut(|events| events.push(self.0));
    }
}

struct Message {
    text: String,
    _drop: Watch,
}
impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

fn prepare(path: &Path) -> Result<(), Box<Message>> {
    let parent = path.parent().unwrap();
    assert!(!parent.is_dir());
    fs::create_dir_all(parent).map_err(|error| {
        let _source = Watch("source");
        assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
        println!(
            "parent=block/nested errno={}",
            error.raw_os_error().unwrap()
        );
        Box::new(Message {
            text: format!("ensure_dirs {}: {error}", parent.display()),
            _drop: Watch("message"),
        })
    })
}

fn main() {
    let root = std::env::args().nth(1).unwrap();
    std::env::set_current_dir(root).unwrap();
    fs::write("block", b"fixture").unwrap();
    panic::set_hook(Box::new(|_| {}));
    let failure = panic::catch_unwind(|| {
        let _input = Watch("input");
        let _path = Watch("path");
        prepare(Path::new("block/nested/hub")).unwrap();
        panic!("unexpected collection");
    })
    .unwrap_err();
    let text = failure.downcast_ref::<String>().unwrap();
    assert!(text.contains("ensure_dirs block/nested: "));
    assert!(!text.contains("/hub"));
    assert_eq!(fs::read("block").unwrap(), b"fixture");
    EVENTS.with_borrow(|events| {
        assert_eq!(events, &["source", "message", "path", "input"]);
        println!("observed {events:?}, blocker intact, leaf excluded");
    });
}

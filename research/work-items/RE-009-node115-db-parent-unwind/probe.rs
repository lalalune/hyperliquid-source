// Independent projection of the core hub preflight. Only synthetic paths.
use node115_db::owned_db_home::OwnedDbDir;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

#[derive(Debug)]
struct Mark(&'static str, Arc<Mutex<Vec<&'static str>>>);
impl Drop for Mark {
    fn drop(&mut self) {
        self.1.lock().unwrap().push(self.0);
    }
}

struct Input {
    home: (String, Mark),
    dirs: BTreeMap<u8, Arc<OwnedDbDir>>,
}

fn prepare(input: Input, inject: bool) {
    let events = &input.home.1.1;
    let rendered = (input.home.0.clone(), Mark("path", events.clone()));
    if inject {
        panic!("injected helper unwind");
    }
    let parent = std::path::Path::new(&rendered.0).parent().unwrap();
    if !parent.is_dir() {
        std::fs::create_dir_all(parent)
            .map_err(|e| (e, Mark("error", events.clone())))
            .unwrap();
    }
    events.lock().unwrap().push("collect");
    assert_eq!(input.dirs.len(), 2);
}

fn main() {
    std::panic::set_hook(Box::new(|info| println!("{info}")));
    let root = std::env::args().nth(1).unwrap();
    std::fs::write(format!("{root}/file"), b"fixture").unwrap();
    for (case, expected) in [
        ("file", &["error", "path", "home"][..]),
        ("inject", &["path", "home"]),
        ("nested", &["collect", "path", "home"]),
    ] {
        let events = Arc::new(Mutex::new(Vec::new()));
        let home = format!("{root}/{case}/hub");
        let key = format!("{home}/0");
        let owner = OwnedDbDir::new(key.clone());
        let weak = Arc::downgrade(&owner);
        let shared = OwnedDbDir::new(format!("{home}/1"));
        let input = Input {
            home: (home, Mark("home", events.clone())),
            dirs: BTreeMap::from([(0, owner), (1, shared.clone())]),
        };
        let result = catch_unwind(AssertUnwindSafe(|| prepare(input, case == "inject")));
        assert_eq!(result.is_ok(), case == "nested");
        assert_eq!(*events.lock().unwrap(), expected);
        assert!(weak.upgrade().is_none());
        assert_eq!(Arc::strong_count(&shared), 1);
        drop(OwnedDbDir::new(key));
        println!("{case} {expected:?} sole released and reacquired, shared count 1");
    }
}

use std::collections::{BTreeSet, btree_set::Iter};
use std::fmt::{Debug, DebugSet};
use std::hint::black_box;

#[path = "../../../../src/node115-checkpoint-discovery/src/lib.rs"]
mod discovery;

#[inline(never)]
fn diagnostic(names: BTreeSet<String>) -> String {
    format!("no checkpoints to load: {names:?}")
}

fn main() {
    // Retain separate callable implementations across ThinLTO.
    black_box(DebugSet::entries::<&String, Iter<String>> as *const ());
    black_box(BTreeSet::<String>::fmt as *const ());
    black_box(<discovery::ScanError as std::fmt::Display>::fmt as *const ());
    for count in [0, 1, 12, 193] {
        let mut names = BTreeSet::new();
        let mut expected = Vec::new();
        for i in (0..count).rev() {
            let name = format!("dir/{i:03}\"β");
            names.insert(name.clone());
            names.insert(name);
            expected.push(format!("\"dir/{i:03}\\\"β\""));
        }
        expected.reverse();
        let owned = diagnostic(names.clone());
        let error = discovery::ScanError::NoHeights(names);
        let message = error.to_string();
        assert_eq!(owned, message);
        assert_eq!(
            message,
            format!("no checkpoints to load: {{{}}}", expected.join(", "))
        );
        println!("names {count} bytes {}", message.len());
    }
}

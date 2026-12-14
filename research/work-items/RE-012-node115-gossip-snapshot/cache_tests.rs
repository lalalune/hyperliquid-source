//! Typed control inputs for the standalone cache function.
extern crate state;
use state::{load, Cached, Greeting, Reply};
use std::sync::Arc;

#[test]
fn missing_cache_owns_a_fresh_unit_each_time() {
    let mut first = None;
    let mut second = None;
    load(&mut first, &None);
    load(&mut second, &None);
    let (a, None) = first.unwrap() else { panic!() };
    let (b, None) = second.unwrap() else { panic!() };
    assert!(matches!(*a, Greeting::Kind2));
    assert!(matches!(*b, Greeting::Kind2));
    assert!(!Arc::ptr_eq(&a, &b));
}

#[test]
fn hit_clones_directory_retains_word_and_shares_greeting() {
    for path in ["", "δ/state/", "a\0b"] {
        let greeting = Arc::new(Greeting::Kind3);
        let cached = Some(Cached {
            greeting: greeting.clone(),
            source: (path.to_owned(), u64::MAX),
        });
        let mut reply: Option<Reply> = None;
        load(&mut reply, &cached);
        assert_eq!(Arc::strong_count(&greeting), 3);
        let (arc, source) = reply.as_mut().unwrap();
        assert!(Arc::ptr_eq(arc, &greeting));
        let (dir, word) = source.as_mut().unwrap();
        assert_eq!(dir, path);
        assert_eq!(*word, u64::MAX);
        dir.push('x');
        assert_eq!(cached.as_ref().unwrap().source.0, path);
        load(&mut reply, &None);
        assert_eq!(Arc::strong_count(&greeting), 2);
    }
}

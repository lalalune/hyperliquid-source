use node115_base::lock_id::{
    CodeLocation,
    diagnostic::{LockId, LockLocation},
    name::LockIdRef,
};
use std::{
    collections::HashMap,
    fmt,
    mem::{align_of, offset_of, size_of},
};

struct FromRegistry<'a>(&'a LockIdRef, &'a HashMap<LockIdRef, String>);

impl fmt::Debug for FromRegistry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt_with_name(f, |key| key.name_in(self.1))
    }
}

fn key(fln: &'static str, line: u32, token: u64) -> LockIdRef {
    LockIdRef {
        location: CodeLocation { fln, line },
        token,
    }
}

#[test]
fn formatter_and_registry_use_the_whole_key() {
    let a = key("a.rs", 7, 16);
    let b = key("b.rs", 7, 16);
    let c = key("a.rs", 8, 16);
    let d = key("a.rs", 7, 17);
    let empty = key("", 0, 0);
    let names = HashMap::from([
        (a, "first".to_owned()),
        (b, "second".to_owned()),
        (c, "third".to_owned()),
        (d, "fourth".to_owned()),
        (empty, String::new()),
    ]);
    let copy = key(Box::leak(String::from("a.rs").into_boxed_str()), 7, 16);
    assert_ne!(copy.location.fln.as_ptr(), a.location.fln.as_ptr());
    assert_eq!(copy.name_in(&names), "first");
    assert_eq!(b.name_in(&names), "second");
    assert_eq!(c.name_in(&names), "third");
    assert_eq!(d.name_in(&names), "fourth");
    assert_eq!(empty.name_in(&names), "");
    assert_eq!(
        format!("{:?}", FromRegistry(&a, &names)),
        r#"Id(first, 16, CodeLocation { fln: "a.rs", line: 7 })"#
    );
    let absent = key("a\n\"", u32::MAX, u64::MAX);
    assert_eq!(
        format!("{:?}", FromRegistry(&absent, &names)),
        r#"Id(unknown(18446744073709551615), 18446744073709551615, CodeLocation { fln: "a\n\"", line: 4294967295 })"#
    );
}

#[test]
fn vtable_field_layout() {
    assert_eq!(size_of::<CodeLocation>(), 24);
    assert_eq!(offset_of!(CodeLocation, line), 16);
    assert_eq!((size_of::<LockIdRef>(), align_of::<LockIdRef>()), (32, 8));
    assert_eq!(offset_of!(LockIdRef, location), 0);
    assert_eq!(offset_of!(LockIdRef, token), 24);
    assert_eq!(offset_of!(LockId<LockIdRef>, deadlock_detection), 32);
    assert_eq!(offset_of!(LockLocation<LockIdRef>, call_location), 32);
    assert_eq!(size_of::<LockLocation<LockIdRef>>(), 56);
}

#[test]
fn registry_key_takes_the_previous_token_and_call_site() {
    use std::sync::atomic::AtomicU64;

    let counter = AtomicU64::new(u64::MAX);
    let line = line!() + 1;
    let last = LockIdRef::next(&counter);
    let first = LockIdRef::next(&counter);
    assert_eq!((last.token, first.token), (u64::MAX, 0));
    assert_eq!(last.location, CodeLocation { fln: file!(), line });
    assert_eq!(first.location.line, line + 1);
}

#[test]
fn remove_incident_edges_uses_both_complete_endpoints() {
    let target = key("a.rs", 7, 16);
    let alias = key(Box::leak("a.rs".to_owned().into_boxed_str()), 7, 16);
    let other_file = key("b.rs", 7, 16);
    let other_line = key("a.rs", 8, 16);
    let other_token = key("a.rs", 7, 17);
    let retained = HashMap::from([
        ((other_line, other_file), 1),
        ((other_file, other_token), 2),
        ((other_token, other_line), 3),
    ]);
    let mut edges = retained.clone();
    edges.insert((target, alias), 4);
    edges.insert((other_file, alias), 5);
    edges.insert((alias, other_line), 6);
    target.remove_incident_edges(&mut edges);
    assert!(edges == retained);
    target.remove_incident_edges(&mut edges);
    assert!(edges == retained);
}

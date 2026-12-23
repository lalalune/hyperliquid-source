// SPDX-License-Identifier: MIT
// Entry after key classification. Child and skip stand in for separate readers.
use std::cell::Cell;
const FIELD: &[u8] = b"\xa8exchange";
const ZERO: &[u8] = &[0];
const OTHER: &[u8] = &[1];
#[derive(Debug, PartialEq)]
enum Failure {
    Missing,
    Duplicate,
    Child(u8),
    Skip(u8),
}
struct Owned<'a>(&'a Cell<usize>);
impl Drop for Owned<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}
fn visit<'a>(
    pairs: &[(&[u8], u8)],
    drops: &'a Cell<usize>,
    calls: &mut String,
) -> Result<Owned<'a>, Failure> {
    let mut value = None;
    for &(key, tag) in pairs {
        match key {
            FIELD | ZERO => {
                if value.is_some() {
                    return Err(Failure::Duplicate);
                }
                calls.push('C');
                if tag != 9 {
                    return Err(Failure::Child(tag));
                }
                value = Some(Owned(drops));
            }
            OTHER => {
                calls.push('S');
                if tag != 9 {
                    return Err(Failure::Skip(tag));
                }
            }
            _ => panic!("outside fixture domain"),
        }
    }
    value.ok_or(Failure::Missing)
}
fn main() {
    use Failure::*;
    let mut total = 0;
    let mut check = |pairs: &[(&[u8], u8)], want: Option<Failure>, trace: &str, releases: usize| {
        let drops = Cell::new(0);
        let mut calls = String::new();
        let out = visit(pairs, &drops, &mut calls);
        assert_eq!(out.as_ref().err(), want.as_ref());
        assert_eq!(calls, trace);
        assert_eq!(drops.get(), releases);
        println!("{pairs:?} {want:?} calls={calls} releases={releases}");
        drop(out);
        assert_eq!(drops.get(), releases + usize::from(want.is_none()));
        total += 1;
    };
    check(&[], Some(Missing), "", 0);
    check(&[(OTHER, 9)], Some(Missing), "S", 0);
    check(&[(OTHER, 1)], Some(Skip(1)), "S", 0);
    for a in [ZERO, FIELD] {
        check(&[(a, 9)], None, "C", 0);
        check(&[(OTHER, 9), (a, 9), (OTHER, 9)], None, "SCS", 0);
        for b in [ZERO, FIELD] {
            check(&[(a, 1), (b, 9)], Some(Child(1)), "C", 0);
            for second in [0, 1, 6, 9] {
                check(&[(a, 9), (b, second)], Some(Duplicate), "C", 1);
                check(&[(a, 9), (OTHER, 9), (b, second)], Some(Duplicate), "CS", 1);
            }
        }
    }
    println!("{total} cases passed");
}

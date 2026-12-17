// Independently authored semantic projection, MIT. Not native ABI or allocator code.
use std::io::{self, BufRead};
#[derive(Debug, PartialEq, Eq)]
enum Child { Absent, Leaf(Vec<u8>), Branch }
#[derive(Debug, PartialEq, Eq)]
enum Destination { Leaf, Branch(Vec<Child>) }
fn event_index(name: &str) -> Option<u64> {
    Some(match name {
        "Deposit" => 0,
        "InvalidatedWithdrawal" => 1,
        "RequestedWithdrawal" => 2,
        "FinalizedWithdrawal" => 3,
        "FinalizedValidatorSetUpdate" => 4,
        "RequestedValidatorSetUpdateEvent" => 5,
        _ => return None,
    })
}
// Assumes successful allocation/appends. Codes follow the observed normal CFG.
fn visit(index: u64, dst: &mut Destination) -> u8 {
    assert!(index < 6); // projection domain; not a target validation claim
    let Destination::Branch(children) = dst else { return 1 };
    let Some(child) = children.first_mut() else { return 2 };
    if *child == Child::Absent { *child = Child::Leaf(Vec::new()); }
    match child {
        Child::Leaf(bytes) => { bytes.extend_from_slice(&index.to_le_bytes()); 4 }
        _ => 0,
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut dst = Destination::Branch(vec![Child::Absent]);
        let mut valid = true;
        for name in line.split(',').filter(|s| !s.is_empty()) {
            if let Some(index) = event_index(name) { assert_eq!(visit(index, &mut dst), 4); }
            else { valid = false; break; }
        }
        if !valid { println!("invalid"); continue; }
        match dst {
            Destination::Branch(c) => match &c[0] {
                Child::Absent => println!("absent"),
                Child::Leaf(bytes) => println!("{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                _ => unreachable!(),
            },
            _ => unreachable!(),
        }
    }
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn guards_and_reuse() {
        for tag in 0..6 {
            let mut leaf = Destination::Leaf;
            assert_eq!(visit(tag, &mut leaf), 1); assert_eq!(leaf, Destination::Leaf);
            let mut empty = Destination::Branch(vec![]);
            assert_eq!(visit(tag, &mut empty), 2); assert_eq!(empty, Destination::Branch(vec![]));
            let mut wrong = Destination::Branch(vec![Child::Branch]);
            assert_eq!(visit(tag, &mut wrong), 0); assert_eq!(wrong, Destination::Branch(vec![Child::Branch]));
            let mut dst = Destination::Branch(vec![Child::Absent, Child::Branch]);
            assert_eq!(visit(tag, &mut dst), 4); assert_eq!(visit(5-tag, &mut dst), 4);
            let bytes = [tag.to_le_bytes(), (5-tag).to_le_bytes()].concat();
            assert_eq!(dst, Destination::Branch(vec![Child::Leaf(bytes), Child::Branch]));
        }
    }
    #[test] fn names_are_exact() {
        for bad in ["deposit", "Deposit ", "", "6", "FinalizedValidatorSetUpdateEvent"] {
            assert_eq!(event_index(bad), None);
        }
    }
}

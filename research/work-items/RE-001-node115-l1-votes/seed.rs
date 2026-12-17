//! Buffered adjacent-tag reader. Only seed is under comparison.
//! Content and the error pointee are opaque ABI stand-ins.
#![allow(dead_code)]
use std::hint::black_box;

#[repr(u8)]
enum Variant { Normal, Child, Parent }
enum VaultRelationship {
    Normal,
    Child,
    Parent { child_addresses: std::collections::BTreeSet<[u8; 20]> },
}
type Error = Box<u64>;
struct Content([u64;4]);
type Decode = Result<VaultRelationship, Error>;

#[inline(never)]
fn unit(c: Content, names: (&str, &str)) -> Result<(), Error> {
    black_box((c,names));
    black_box(Ok(()))
}

#[inline(never)]
fn parent(c: Content) -> Decode {
    black_box(c);
    black_box(Ok(VaultRelationship::Normal))
}

#[inline(never)]
fn seed(tag: Variant, c: Content) -> Decode {
    match tag {
        Variant::Normal => unit(c, ("VaultRelationship", "Normal")).map(|_| VaultRelationship::Normal),
        Variant::Child => unit(c, ("VaultRelationship", "Child")).map(|_| VaultRelationship::Child),
        Variant::Parent => parent(c),
    }
}

fn main() {
    let _ = black_box(seed(black_box(Variant::Child), black_box(Content([0;4]))));
}

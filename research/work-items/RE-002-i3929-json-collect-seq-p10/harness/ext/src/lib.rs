//! Integer newtypes that live outside the crate that writes the containers, as they do in the node.
use serde::{Serialize, Serializer};

/// Forwards by hand.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct X1(pub u64);
impl Serialize for X1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
/// Forwards through serialize_newtype_struct.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct X2(pub u64);
/// The other integer widths of the same size, each with an itoa writer of its own.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct I1(pub i64);
impl Serialize for I1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct I2(pub i64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Z1(pub usize);
impl Serialize for Z1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Z2(pub usize);
/// u32 forms of the same.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct U1(pub u32);
impl Serialize for U1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct U2(pub u32);
/// String newtypes of this crate: forwarded by hand and derived.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct S1(pub String);
impl Serialize for S1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct S2(pub String);

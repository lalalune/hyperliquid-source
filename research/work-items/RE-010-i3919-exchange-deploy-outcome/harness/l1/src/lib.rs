//! Functions of the node crate `l1`. Names are descriptive.
#![allow(dead_code)]
pub mod error;
pub mod exchange;
pub mod names;
pub mod outcomes;
pub mod owners;
pub mod user;

pub fn keep() {
    outcomes::keep();
    names::keep();
}

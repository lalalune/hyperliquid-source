//! Token amount in wei. The node reports a subtraction
//! below zero at line 6, column 1 of this file: the
//! Location of a macro call.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);
impl_qty_sub!(Wei);

//! Wei quantity arithmetic. Node #115 reports an overflowing add at this file, line 6, column 1:
//! the Location of a macro invocation, so the operator impls come from a macro called on line 6.
//! An overflowing add records event kind 0 and saturates.
use crate::overflow_event;
pub struct Wei(pub u64);
impl_qty_add!(Wei);

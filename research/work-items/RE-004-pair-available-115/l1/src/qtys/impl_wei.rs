//! Wei quantity arithmetic (node 115 file l1/src/qtys/impl_wei.rs). Node 115 reports the underflow
//! alert of a checked subtraction at this file, line 6, column 1: the Location of a macro invocation,
//! so the operator comes from a macro called on line 6. Names are provisional; other lines not recovered.

pub struct Wei(pub u64);
impl_qty_sub!(Wei);

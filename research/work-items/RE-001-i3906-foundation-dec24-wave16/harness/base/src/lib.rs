//! Harness for the two order-count functions of node #115, 0x23f6680 and 0x23f6a30.
//! `order_counts` is the reconstruction. `others` holds further users of the same generic helpers: with them the compiler
//! keeps the hash, the table search and the map entry functions as calls, as the node has them.
pub mod l1_map;
pub mod order_counts;
pub mod others;
pub mod user;

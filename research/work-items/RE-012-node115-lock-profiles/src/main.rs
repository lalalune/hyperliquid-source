//! Static entry points for the node #115 lock observer factory.
use net_utils::rw_lock::{Access, Rules};
use std::{fmt::Display, hint::black_box};

fn main() {
    black_box(net_utils::rw_lock::minute::MinuteCounter::increment as *const ());
    black_box(Access::fmt as *const ());
    black_box(Rules::acquire as *const ());
    black_box(Rules::compute as *const ());
}

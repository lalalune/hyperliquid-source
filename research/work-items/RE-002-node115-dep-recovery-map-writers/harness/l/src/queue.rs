//! The emptiness test of a price level queue: a function of its own, also used by address.
use super::book::PriorityDequeEntry;
use std::collections::VecDeque;
#[inline(never)] pub fn is_empty(queue: &VecDeque<PriorityDequeEntry>) -> bool { queue.is_empty() }
#[used] static QUEUE_TEST: fn(&VecDeque<PriorityDequeEntry>) -> bool = is_empty;

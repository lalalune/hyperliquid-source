use crate::link::{Address, Frame, Link, Timed};
use base::l1_map::L1Map;
use std::{collections::BTreeSet, time::Instant};
use tokio::sync::mpsc::{Permit, Sender, UnboundedSender};

#[repr(C)]
pub struct Links {
    pub links: L1Map<Address, Link>,
    pub traced: BTreeSet<Address>,
}

/// The node computes `traced` and does not use it: its reader is compiled out.
fn push(sender: &Sender<Timed>, timed: Timed, _traced: bool) {
    let _ = sender.try_send(timed);
}

/// 0x57e77f0
#[inline(never)]
pub fn send(this: &Links, to: &Address, frame: Frame) {
    if let Some(link) = this.links.get(to) {
        push(&link.sender, Timed { frame, at: Instant::now() }, this.traced.contains(to));
    }
}

/// Not compared: more users of the queue's `push`.
#[inline(never)]
pub fn send_unbounded(sender: &UnboundedSender<Timed>, timed: Timed) -> bool {
    sender.send(timed).is_ok()
}

#[inline(never)]
pub fn send_permit(permit: Permit<'_, Timed>, timed: Timed) {
    permit.send(timed)
}

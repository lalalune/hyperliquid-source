//! Clean-room model of the "in_msg forwarder" thread of node #115 (0x5a35480) and its launcher.
//! Names are descriptive, not recovered.
use links_up::{Bytes, Links};
use messages::{Outbound, Task};
use std::hint::black_box;
use std::ptr::drop_in_place;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

mod fill;

pub struct Input {
    end: UnboundedReceiver<Task>,
    pending: Arc<AtomicU64>,
    _name: &'static str,
}

pub struct Output {
    end: UnboundedSender<Task>,
    pending: Arc<AtomicU64>,
    _name: &'static str,
    _limit: usize,
}

#[repr(C)]
pub struct Replay {
    links: Links,
    _rest: [u64; 3],
}

impl Input {
    #[inline]
    fn next(&mut self) -> Option<Task> {
        let task = self.end.blocking_recv();
        if task.is_some() {
            self.pending.fetch_sub(1, Relaxed);
        }
        task
    }
}

impl Replay {
    #[inline]
    fn publish(&self, item: Bytes) -> bool {
        links_up::publish(&self.links.plain, item)
    }
}

/// Hands the item over; a rejected item is dropped here.
#[inline]
fn put<T>(end: &UnboundedSender<T>, item: T) -> bool {
    if let Err(rejected) = end.send(item) {
        drop(rejected);
        return false;
    }
    true
}

/// Copies every raw outbound message to the replay link, then passes each task on.
#[inline(never)]
pub fn start(mut input: Input, replay: Replay) -> Input {
    let (output, result) = pair("forwarded in msg");
    launch::launch("in_msg forwarder", Box::new(move || {
        let (input, replay, output) = (&mut input, &replay, &output);
        while let Some(task) = input.next() {
            if let Task::Send(message) = &task {
                if let Outbound::Bytes(bytes) = &**message {
                    replay.publish(bytes.clone());
                }
            }
            let pending = output.pending.as_ref();
            pending.fetch_add(1, Relaxed);
            if !put(&output.end, task) {
                pending.fetch_sub(1, Relaxed);
            }
        }
    }));
    result
}

#[inline(always)]
fn pair(name: &'static str) -> (Output, Input) {
    let (tx, rx) = mpsc::unbounded_channel();
    let pending = Arc::new(AtomicU64::new(0));
    let output = Output { end: tx, pending: pending.clone(), _name: name, _limit: 5000 };
    (output, Input { end: rx, pending, _name: name })
}

/// Keeps the launcher and the shared drop functions as separate functions.
#[inline(never)]
pub fn keep() {
    fill::queues::keep();
    fill::shots::keep();
    black_box(start as *const ());
    black_box([drop_in_place::<Task> as *const ()]);
    black_box([drop_in_place::<Input> as *const ()]);
    black_box([drop_in_place::<Output> as *const ()]);
    black_box([drop_in_place::<Links> as *const ()]);
    black_box([drop_in_place::<UnboundedReceiver<Task>> as *const ()]);
    black_box([drop_in_place::<UnboundedSender<Task>> as *const ()]);
    black_box([links_up::kn as *const ()]);
    black_box([links_up::kf as *const ()]);
    black_box([links_up::kc as *const ()]);
}

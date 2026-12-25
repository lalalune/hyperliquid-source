//! A bounded Tokio broadcast channel for events of 24 bytes. Only the machine code of its constructor is compared.
use std::hint::black_box;
use tokio::sync::broadcast::{Receiver, Sender, channel};

/// What the channel carries: 24 bytes with a niche and a destructor that can unwind.
#[derive(Clone)]
pub struct Event(pub String);
impl Drop for Event {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0.len()) == 3 {
            panic!("{}", self.0);
        }
    }
}

#[inline(never)]
fn first(capacity: usize) -> (Sender<Event>, Receiver<Event>) {
    channel(capacity)
}
/// A second caller, so that the constructor stays a function.
#[inline(never)]
fn second(capacity: usize) -> Sender<Event> {
    channel(capacity).0
}

/// A box of size zero, built in the codegen unit of `tokio::sync::broadcast`: the unit is the one of the self type.
/// With it LLVM does not specialise the allocation helper of `Box::new` for sizes above zero.
pub struct Mark;
trait EmptyBox {
    fn build();
}
impl EmptyBox for Sender<Mark> {
    #[inline(never)]
    fn build() {
        black_box(Box::new(()));
    }
}

#[inline(never)]
pub fn users() {
    black_box(first as fn(_) -> _);
    black_box(second as fn(_) -> _);
    black_box(<Sender<Mark> as EmptyBox>::build as fn());
}

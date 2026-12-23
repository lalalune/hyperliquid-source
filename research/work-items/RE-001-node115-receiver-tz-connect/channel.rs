use std::sync::mpsc::Receiver;
#[unsafe(no_mangle)]
pub static RX: unsafe fn(*mut Receiver<usize>) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
pub fn consume(r: Receiver<usize>) { drop(r) }
fn main() {std::hint::black_box((RX, consume));}

use std::sync::Arc;
use tokio::sync::mpsc;
pub type Message = Arc<Vec<u8>>;
#[inline(never)]
pub fn release(m: Message) {
    drop(m)
}
#[inline(never)]
pub fn tx(tx: mpsc::UnboundedSender<Message>) {
    drop(tx)
}
#[inline(never)]
pub fn rx(rx: mpsc::UnboundedReceiver<Message>) {
    drop(rx)
}

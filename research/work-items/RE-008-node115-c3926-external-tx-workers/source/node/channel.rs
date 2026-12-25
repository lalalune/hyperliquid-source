//! node/src/channel.rs: a channel whose items may also be delivered at a later time.
use chrono::NaiveDateTime;
use net::{channel, Receiver, Sender};
/// Senders of one channel: `due` items wait for their time, `plain` items do not.
pub struct Scheduled<T> { pub due: Sender<(NaiveDateTime, T)>, pub plain: Sender<T> }
/// The channel and the task that moves due items to the plain queue.
pub fn scheduled<T: Send + 'static>(label: &'static str, named: bool) -> (Scheduled<T>, Receiver<T>) {
    let (due, mut input) = channel::<(NaiveDateTime, T)>(label, 5000);
    let (plain, output) = channel::<T>(label, 5000);
    base::spawn_optional(named.then(|| format!("{label}_forwarder")).as_deref(), {
        let tx = plain.clone();
        async move {
            while let Some((at, item)) = input.recv().await {
                base::sleep_seconds(base::until(at, net::now())).await;
                if tx.send(item).is_err() { return; }
            }
        }
    });
    (Scheduled { due, plain }, output)
}
impl<T> Scheduled<T> {
    pub fn send(&self, item: T) { let _ = self.plain.send(item); }
    pub fn send_at(&self, at: NaiveDateTime, item: T) { let _ = self.due.send((at, item)); }
}

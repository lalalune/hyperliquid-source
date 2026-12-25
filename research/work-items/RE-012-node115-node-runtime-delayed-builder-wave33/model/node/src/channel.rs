//! node/src/channel.rs: a channel whose items are forwarded when they are due.
use chrono::NaiveDateTime;
use net_utils::channel::{channel, Receiver, Sender};

pub fn delayed<T: Send + 'static>(
    label: &'static str,
    named: bool,
) -> ((Sender<(NaiveDateTime, T)>, Sender<T>), Receiver<T>) {
    let (input, mut rx) = channel::<(NaiveDateTime, T)>(label, 5000);
    let (tx, output) = channel::<T>(label, 5000);
    base::spawn_named(named.then(|| format!("{label}_forwarder")).as_deref(), Box::pin({
        let forward = tx.clone();
        async move {
        while let Some((due, item)) = rx.recv().await {
            base::sleep_seconds(base::time::until(due, base::time::now())).await;
            if forward.send(item).is_err() {
                // Not `break`: the target releases both channel ends separately here.
                return;
            }
        }
    }}));
    ((input, tx), output)
}

base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
base::filler!(g0 13 g1 14 g2 15 g3 16 g4 17 g5 18 g6 19 g7 20 g8 21 g9 22);
#[cfg(feature = "workers")]
base::filler!(g10 23 g11 24 g12 25 g13 26);

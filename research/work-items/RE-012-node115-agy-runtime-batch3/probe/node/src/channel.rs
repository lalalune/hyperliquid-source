use chrono::NaiveDateTime;
use net_utils::channel::{channel, Receiver, Sender};

pub struct DelayedSender<T> {
    pub delayed: Sender<(NaiveDateTime, T)>,
    pub immediate: Sender<T>,
}

#[inline(never)]
pub fn delayed<T: Send + 'static>(label: &'static str, named: bool) -> (DelayedSender<T>, Receiver<T>) {
    let (input, mut rx) = channel::<(NaiveDateTime, T)>(label, 5000);
    let (tx, output) = channel::<T>(label, 5000);
    base::spawn_optional(
        named.then(|| format!("{label}_forwarder")).as_deref(),
        {
            let tx_clone = tx.clone();
            async move {
                while let Some((due, item)) = rx.recv().await {
                    base::sleep_seconds(base::time::until(due, base::time::now())).await;
                    if tx_clone.send(item).is_err() { return; }
                }
            }
        },
    );
    (DelayedSender { delayed: input, immediate: tx }, output)
}

#[inline(never)]
pub fn delayed_extra<T: Send + 'static>(label: &'static str, named: bool) -> (DelayedSender<T>, Receiver<T>) {
    let (input, mut rx) = channel::<(NaiveDateTime, T)>(label, 5000);
    let (tx, output) = channel::<T>(label, 5000);
    let name = named.then(|| format!("{label}_forwarder"));
    let name_ref = name.as_deref();
    base::spawn_optional(
        name_ref,
        {
            let tx_clone = tx.clone();
            async move {
                while let Some((due, item)) = rx.recv().await {
                    base::sleep_seconds(base::time::until(due, base::time::now())).await;
                    if tx_clone.send(item).is_err() { return; }
                }
            }
        },
    );
    drop(name);
    (DelayedSender { delayed: input, immediate: tx }, output)
}

base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
base::filler!(g0 13 g1 14 g2 15 g3 16 g4 17 g5 18 g6 19 g7 20 g8 21 g9 22);
#[cfg(feature = "workers")]
base::filler!(g10 23 g11 24 g12 25 g13 26);

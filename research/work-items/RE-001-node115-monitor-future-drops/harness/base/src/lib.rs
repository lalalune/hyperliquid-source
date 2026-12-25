//! Launcher of supervised threads: a Tokio task polls the join handle once a second and reports the end of the
//! thread through a one-shot channel. After `src/node115-base/src/supervision.rs` of this repository.
use std::any::Any;
use std::thread;
use std::time::Duration;
use tokio::sync::oneshot::{channel, Receiver};

async fn timer_wait(seconds: f64) {
    tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
}
pub async fn wait(seconds: f64) {
    if seconds == 0.0 {
        return;
    }
    timer_wait(seconds).await;
    debug_assert!(seconds.is_finite() && seconds > 0.0);
}
pub fn panic_message(payload: Box<dyn Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(move || format!("{payload:?}"))
}
pub fn crasher(kind: &'static str, name: &str, rx: Receiver<String>) {
    let owned = name.to_owned();
    drop(tokio::spawn(async move {
        let result = rx.await;
        println!("{kind} crashing process name={owned}:\n{result:?}");
        wait(20.0).await;
        std::process::exit(1);
    }));
}
pub fn thread_spawn_forever<F: FnOnce() + Send + 'static>(name: &str, task: F) {
    let description = thread::current().name().map_or_else(|| name.to_owned(), |parent| format!("{parent}:{name}"));
    let handle = thread::Builder::new().name(description).spawn(task).expect("failed to spawn thread");
    let (tx, rx) = channel();
    drop(tokio::spawn(async move {
        while !handle.is_finished() {
            wait(1.0).await;
        }
        match handle.join() {
            Ok(()) => tx.send("crashing because thread_spawn_forever ended".to_owned()).unwrap(),
            Err(panic) => {
                let err = panic_message(panic);
                tx.send(format!("crashing because thread_spawn_forever ended with error, err={err}")).unwrap()
            }
        }
    }));
    crasher("thread_spawn_forever", name, rx);
}

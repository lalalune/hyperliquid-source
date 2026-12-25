//! Launching a named thread and watching it. Blank lines keep the panic locations at the node's line numbers.
use std::any::Any;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::oneshot::{Receiver, Sender, channel};

pub type Work = Box<dyn FnOnce() + Send>;

pub async fn sleep_seconds(seconds: f64) {
    match &seconds {
        0.0 => (),
        delay => wait(*delay).await,
    }
}

async fn wait<D: Into<f64>>(seconds: D) {
    tokio::time::sleep(Duration::from_secs_f64(seconds.into())).await;
}

#[inline(never)]
fn panic_message(payload: Box<dyn Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(ToString::to_string)
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(move || format!("{payload:?}"))
}

fn start(name: &str, task: Work) -> JoinHandle<()> {
    thread::Builder::new().name(name.to_owned()).spawn(task).expect("failed to spawn thread")
}






























































































































/// Watches the thread once a second and reports its end.
pub fn thread_spawn_forever(name: &str, task: Work) -> Receiver<String> {
    let thread = start(name, task);
    let (tx, rx) = channel();
    tokio::spawn(async move {
        while !thread.is_finished() {
            sleep_seconds(1.0).await;
        }







        match thread.join() {
            Ok(_) => tx.send("crashing because thread_spawn_forever ended".to_owned()).unwrap(),
            Err(panic) => {
                let err = panic_message(panic);
                tx.send(format!(
                    "crashing because thread_spawn_forever ended with error, err={err}"
                ))



                    .unwrap()
            }
        }
    });
    rx
}

/// A second instance keeps the callees from being inlined into the first; it is not compared.
pub fn second_caller(name: &str, task: Work) -> Receiver<String> {
    let thread = start(name, task);
    let (tx, rx) = channel();
    tokio::spawn(async move {
        while !thread.is_finished() {
            sleep_seconds(1.0).await;
        }
        match thread.join() {
            Ok(_) => tx.send("crashing because thread_spawn_forever ended".to_owned()).unwrap(),
            Err(panic) => {
                let err = panic_message(panic);
                tx.send(format!(
                    "crashing because thread_spawn_forever ended with error, err={err}"
                ))
                    .unwrap()
            }
        }
    });
    rx
}

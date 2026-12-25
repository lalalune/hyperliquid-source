//! Launching and watching named workers. Blank lines keep the panic locations at the node's line numbers.
use crate::log::warning;
use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::Once;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use crate::observer::Observer;
use metrics::TaskMonitor;
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use std::sync::LazyLock;
use tokio::sync::oneshot::{channel, Receiver, Sender};

pub type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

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

/// Stands for the exit at 0x15d6070.
#[inline(never)]
pub fn stop() -> ! {
    println!();
    std::process::exit(1)
}

#[inline(never)]
fn panic_message(payload: Box<dyn Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(ToString::to_string)
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(move || format!("{payload:?}"))
}

/// Stands for the thread monitor 0x15ec360, which this source does not match yet.
fn monitor(thread: JoinHandle<()>, tx: Sender<String>) -> impl Future<Output = ()> {
    async move {
        while !thread.is_finished() {
            sleep_seconds(1.0).await;
        }
        match thread.join() {
            Ok(()) => tx.send("crashing because thread_spawn_forever ended".to_owned()).unwrap(),
            Err(panic) => {
                let err = panic_message(panic);
                tx.send(format!("crashing because thread_spawn_forever ended with error, err={err}")).unwrap()
            }
        }
    }
}

pub fn thread_spawn_forever(name: &str, task: Work) {
    let handle = thread::Builder::new().name(name.to_owned()).spawn(task).expect("failed to spawn thread");
    let (tx, rx) = channel();
    drop(tokio::spawn(monitor(handle, tx)));
    crasher("thread_spawn_forever", name, rx);
}

static TOKIO_SCHEDULED_OBSERVERS_INIT: Once = Once::new();

/// Stands for the process-wide hook the first launch installs.
#[inline(never)]
fn install_hook() {
    std::hint::black_box(0u8);
}

/// Stands for the shared launcher of named workers.
#[inline(never)]
fn launch(name: &str, forever: bool, task: Task) {
    let _ = std::hint::black_box((name, forever, task));
}

pub fn spawn<F: Future<Output = ()> + Send + 'static>(name: &str, task: F) {
    start(name, Box::pin(task))
}



































































































































/// Not generic, so the private static and the private launcher stay hidden.
pub fn start(name: &str, task: Task) {
    TOKIO_SCHEDULED_OBSERVERS_INIT.call_once(|| install_hook());
    launch(name, true, task)
}

/// Not generic, for workers that may end.
pub fn start_once(name: &str, task: Task) {
    launch(name, false, task)
}


































/// Reports the end of a supervised worker, waits for the logs, and exits.
fn crasher(kind: &'static str, name: &str, rx: Receiver<String>) {
    let owned = name.to_owned();
    let crasher_of_the_worker = tokio::spawn(async move {
        let result = rx.await;
        warning!("{kind} crashing process name={owned}:\n{result:?}");
        sleep_seconds(20.0).await;
        stop();
    });
    drop(crasher_of_the_worker);
}

pub fn keep(name: &str) {
    let (tx, rx) = channel();
    crasher("tokio_spawn_forever", name, rx);
    let _ = tx.send(name.to_owned());
    drop(tokio::spawn(async { sleep_seconds(3.0).await }));
    warning!("{name}");
}

pub static ALL_SCHEDULED: LazyLock<Mutex<Observer>> = LazyLock::new(|| Mutex::new(std::hint::black_box(None).unwrap()));
pub static NAMED_SCHEDULED: LazyLock<Mutex<FxHashMap<String, Observer>>> = LazyLock::new(|| Mutex::new(FxHashMap::default()));

fn seconds(duration: Duration) -> f64 {
    duration.as_nanos() as f64 * 1e-9
}

/// Changes a value in place and passes it on, like the `tap` crate.
fn tap<T>(mut value: T, change: impl FnOnce(&mut T)) -> T {
    change(&mut value);
    value
}














/// Reports once a minute how long the polls of a worker wait for a thread.
pub fn watch(name: String, monitor: TaskMonitor) {
    let tokio_scheduled_duration_watcher_task = tokio::spawn(async move {
        for metrics in monitor.intervals() {
            let count = metrics.total_scheduled_count;
            let seconds = seconds(metrics.mean_scheduled_duration());
            // Only workers with this prefix have an observer of their own. The panic locations fix the
            // lines and columns of both records.
            if name.starts_with("tokio_scheduled_observer") {
                // A new observer starts with a second threshold of one second.

                NAMED_SCHEDULED
                                    .lock()
                                    .entry(name.clone())
                                    .or_insert_with(|| {
                                        let observer = Observer::new(1, 0.1, &name);
                                        tap(observer, |observer| {
                                            observer.secondary = Some(1.0);
                                        })
                                    })
                                    .record(seconds, count);
            }




            // Every worker counts here.

            ALL_SCHEDULED.lock().record(seconds, count);
            sleep_seconds(60.0).await;
        }
    });
    drop(tokio_scheduled_duration_watcher_task);
}

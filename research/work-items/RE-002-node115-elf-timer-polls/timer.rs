// RE-002 #3929. Retain the outer poll alone or both independently callable polls.
use std::{future::Future, hint::black_box, time::Duration};

fn addr<F: Future>(_: &F) -> *const () {
    F::poll as *const ()
}

#[cfg(not(separate))]
fn timers(seconds: f64) -> [*const (); 1] {
    [addr(&sleep_seconds(seconds))]
}

#[cfg(separate)]
fn timers(seconds: f64) -> [*const (); 2] {
    [addr(&sleep_seconds(seconds)), addr(&wait(seconds))]
}

fn main() {
    black_box(timers as *const ());
}

async fn sleep_seconds(seconds: f64) {
    match &seconds {
        0.0 => (),
        delay => wait(*delay).await,
    }
}

#[cfg(not(control))]
fn wait(seconds: f64) -> impl Future<Output = ()> {
    async move {
        tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
    }
}

#[cfg(control)]
async fn wait(seconds: f64) {
    tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
}

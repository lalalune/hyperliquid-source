#![forbid(unsafe_code)]
//! Background refresh of the outcome metadata cache.
use myinner::{sleep, BoxFuture, Caches, OutcomeMeta, State};
use std::hint::black_box;
use std::sync::Arc;

macro_rules! direct {
    ($name:ident -> $reply:ty) => {
        async fn $name(this: &Arc<State>) -> $reply {
            this.$name(stringify!($name)).await
        }
    };
}
direct! { outcome_meta_compute -> OutcomeMeta }

const FILE: &str = "info_server/src/abci_state_info_handler.rs";

pub fn refresh(caches: Arc<Caches>, state: Arc<State>) -> BoxFuture<'static, ()> {
    Box::pin(async move {
        loop {
            sleep(10.0).await;
            caches.outcome_meta.set(FILE, 838, Arc::new(outcome_meta_compute(&state).await));
        }
    })
}

#[inline(never)]
fn once<'a>(state: &'a Arc<State>) -> BoxFuture<'a, u64> {
    Box::pin(async move {
        let value = std::mem::ManuallyDrop::new(outcome_meta_compute(state).await);
        value.word
    })
}

#[inline(never)]
fn wait(seconds: f64) -> BoxFuture<'static, ()> {
    Box::pin(async move { sleep(seconds).await })
}

pub fn run() {
    let state = black_box(Arc::new(State(myinner::Lock::new(0))));
    drop(black_box(once(&state)));
    drop(black_box(wait(1.0)));
    let caches = black_box(Arc::new(Caches::new()));
    drop(black_box(refresh(caches, state)));
}

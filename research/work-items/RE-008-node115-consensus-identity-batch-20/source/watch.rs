//! Model of the watcher that follows `consensus_override_fraction` in node #115. MIT.
use settings::{Chain, Key, Lock, Settings};
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

/// A sender that counts queued values. A failed send takes its count back.
pub struct Counted { pub end: mpsc::UnboundedSender<f64>, pub counter: Arc<AtomicU64>, pub fixed: [u64; 3] }
impl Counted {
    #[inline]
    pub fn send(&self, value: f64) -> Result<(), f64> {
        self.counter.fetch_add(1, Ordering::SeqCst);
        self.end.send(value).map_err(|e| {
            self.counter.fetch_sub(1, Ordering::SeqCst);
            e.0
        })
    }
}

pub mod delay {
    use std::time::Duration;

    pub async fn sleep_seconds(seconds: f64) {
        match &seconds {
            0.0 => (),
            delay => wait(*delay).await,
        }
    }
    async fn wait<D: Into<f64>>(seconds: D) {
        tokio::time::sleep(Duration::from_secs_f64(seconds.into())).await;
    }
    /// Other users of the delay. They keep its poll function out of line.
    pub async fn twice() {
        sleep_seconds(1.0).await;
        sleep_seconds(std::hint::black_box(2.0)).await
    }
    pub async fn once(x: u64) {
        sleep_seconds(x as f64).await;
        std::hint::black_box(x);
    }
}

/// The fraction that applies until the first override.
#[inline]
fn initial(chain: Chain) -> f64 {
    match chain {
        Chain::Zero => 0.6,
        Chain::One => 0.0,
        Chain::Two => 0.001,
        Chain::Three => 0.6,
    }
}

/// Polls the setting every five seconds and sends each finite value below the last one sent.
pub fn watch(tx: Counted, settings: Arc<Settings>, chain: Chain) -> impl Future<Output = ()> {
    async move {
        let mut last: Option<f64> = None;
        loop {
            delay::sleep_seconds(5.0).await;
            if let Some(fraction) = settings.query("consensus_override_fraction")
                && fraction.is_finite()
                && fraction < last.unwrap_or_else(|| initial(chain))
            {
                let _ = tx.send(fraction);
                last = Some(fraction);
            }
        }
    }
}

/// Another user of the lock scope. It keeps all its arguments alive.
#[inline(never)]
fn ask(settings: &Settings, index: u64) -> Option<f64> {
    settings.lock.scope((settings, &Key::Field { group: 0, index }), index == 7)
}

fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_time().build().unwrap();
    let settings = Arc::new(Settings { head: [1; 38], lock: Lock { words: [1; 8] } });
    black_box(ask(&settings, 5));
    settings::release(&mut black_box(vec![settings.clone()]), settings.clone());
    let (end, _receiver) = mpsc::unbounded_channel();
    let tx = Counted { end, counter: Arc::new(AtomicU64::new(0)), fixed: [1; 3] };
    let tasks: [Pin<Box<dyn Future<Output = ()>>>; 3] =
        [Box::pin(delay::twice()), Box::pin(delay::once(3)), Box::pin(watch(tx, settings, black_box(Chain::Three)))];
    for task in tasks {
        runtime.block_on(task);
    }
}

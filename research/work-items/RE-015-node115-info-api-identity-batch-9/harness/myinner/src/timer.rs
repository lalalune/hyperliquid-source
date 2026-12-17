//! Stand-in for the timer and its one-argument sleep.
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Arc;

/// Scheduler handles of the timer.
pub struct Current(pub u64);
pub struct Multi(pub u64, pub u64);
impl Drop for Current {
    fn drop(&mut self) {
        black_box(self.0);
    }
}
impl Drop for Multi {
    fn drop(&mut self) {
        black_box(self.0);
    }
}
#[derive(Clone)]
pub enum Driver {
    Current(Arc<Current>),
    Multi(Arc<Multi>),
}
pub struct Timer {
    driver: Driver,
    links: [u64; 4],
    waker: Option<std::task::Waker>,
    state: [u64; 4],
}
impl Drop for Timer {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.links);
    }
}
pub struct Delay {
    driver: Driver,
    timer: Option<Timer>,
}
impl Delay {
    #[inline(never)]
    fn new(seconds: f64) -> Self {
        let driver = black_box(Driver::Current(Arc::new(Current(seconds as u64))));
        Delay { driver, timer: None }
    }
}
impl Future for Delay {
    type Output = ();
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        let this = &mut *self;
        if black_box(this.timer.is_none()) {
            this.timer = Some(Timer { driver: this.driver.clone(), links: [0; 4], waker: Some(cx.waker().clone()), state: [0; 4] });
            return std::task::Poll::Pending;
        }
        std::task::Poll::Ready(())
    }
}

async fn sleep_inner(seconds: f64) {
    let seconds = convert(seconds);
    Delay::new(seconds).await
}

#[inline(always)]
fn convert(seconds: f64) -> f64 {
    let mut words = black_box([seconds; 8]);
    for (place, word) in words.iter_mut().enumerate() {
        if *word < place as f64 {
            *word = black_box(*word * 2.0 + place as f64);
        }
        black_box(&format!("{word} {place}"));
    }
    black_box(words.iter().sum::<f64>())
}

/// Waits for a number of seconds.
pub async fn sleep(seconds: f64) {
    if seconds == 0.0 {
        return;
    }
    sleep_inner(seconds).await;
    black_box(seconds);
}

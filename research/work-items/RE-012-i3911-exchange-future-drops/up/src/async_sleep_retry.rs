//! Retry an async operation with a fixed delay.
use anyhow::{Error, Result};
use node115_base::limited_display::LimitedDisplay;
use std::time::Duration;

pub struct AsyncSleepRetry<'a, B> { pub operation: B, pub description: &'a str, pub kind: usize, pub seconds: f64 }

impl<B, F, T> AsyncSleepRetry<'_, B> where B: Fn() -> F, F: Future<Output = Result<T>> {
    pub async fn forever(&self, observe: impl FnMut(&str)) -> T { self.retry(usize::MAX, observe).await.unwrap() }
    pub async fn retry(&self, attempts: usize, mut observe: impl FnMut(&str)) -> Result<T> {
        let mut last = None;
        for index in 0..attempts.max(1) {
            match (self.operation)().await {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let message = format!("AsyncSleepRetry::retry desc=[{}] n_tries={index} failed: {error}", self.description);
                    observe(&message);
                    last = Some(message);
                    sleep_seconds(self.seconds).await;
                }
            }
        }
        Err(Error::msg(format!("{} @@ [n_retries: {:?}]", LimitedDisplay(format_args!("async_sleep_retry retries exhausted: {}", last.unwrap_or_default())), LimitedDisplay(&attempts))))
    }
}
pub async fn sleep_seconds(seconds: f64) {
    match &seconds { 0.0 => (), delay => wait(*delay).await }
}
async fn wait<D: Into<f64>>(seconds: D) { tokio::time::sleep(Duration::from_secs_f64(seconds.into())).await; }
fn describe(reason: &String, attempts: &usize) -> String { format!("{} @@ [n_retries: {:?}]", LimitedDisplay(format_args!("async_sleep_retry retries exhausted: {reason}")), LimitedDisplay(attempts)) }
fn owned(reason: String, attempts: &usize) -> String { format!("{} @@ [n_retries: {:?}]", LimitedDisplay(format_args!("async_sleep_retry retries exhausted: {reason}")), LimitedDisplay(attempts)) }
fn owned2(reason: String, attempts: &usize) -> String { let text = format!("{} @@ [n_retries: {:?}]", LimitedDisplay(format_args!("async_sleep_retry retries exhausted: {reason}")), LimitedDisplay(attempts)); text }
fn owned3(attempts: &usize, reason: String) -> String { format!("{} @@ [n_retries: {:?}]", LimitedDisplay(format_args!("async_sleep_retry retries exhausted: {reason}")), LimitedDisplay(attempts)) }
fn failure(reason: String, attempts: &usize) -> Error { let text = owned(reason, attempts); Error::msg(text) }

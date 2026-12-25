//! Launchers of base/src/lu.rs. Only the call shapes are claimed; bodies are stand-ins. MIT.
use std::{future::Future, hint::black_box, pin::Pin, sync::Once};
pub type Task = Pin<Box<dyn Future<Output = ()> + Send>>;
#[inline(never)]
fn check<T>(value: &T) { black_box(value); assert!(black_box(true)); }
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }
macro_rules! fill { ($e:expr) => {{ seven!($e); seven!($e); seven!($e); seven!($e); seven!($e); seven!($e) }}; }
static INIT: Once = Once::new();
#[inline(never)]
fn observers() { check(&0u8) }
#[inline(never)]
fn spawn_boxed(name: &str, forever: bool, task: Task) { fill!(check(&(name, forever, &task))); drop(task) }
/// Not generic, so the static and the private helper stay hidden.
pub fn launch(name: &str, task: Task) { INIT.call_once(|| observers()); spawn_boxed(name, true, task) }
pub fn spawn<F: Future<Output = ()> + Send + 'static>(name: &str, task: F) { launch(name, Box::pin(task)) }
#[inline(never)]
pub fn launch_optional(name: Option<&str>, task: Task) { fill!(check(&(name, &task))); match name { Some(name) => launch(name, task), None => spawn_boxed("", false, task) } }
pub fn spawn_optional<F: Future<Output = ()> + Send + 'static>(name: Option<&str>, task: F) { launch_optional(name, Box::pin(task)) }
#[inline(never)]
pub fn other(name: &str, forever: bool, task: Task) { spawn_boxed(name, forever, task) }
/// Delay of a scheduled item.
pub async fn sleep_seconds(seconds: f64) { match &seconds { 0.0 => (), delay => wait(*delay).await } }
async fn wait(seconds: f64) { tokio::time::sleep(std::time::Duration::from_secs_f64(seconds)).await }
pub fn until(due: chrono::NaiveDateTime, now: chrono::NaiveDateTime) -> f64 {
    if due < now { return 0.0; }
    let d = due - now;
    (d.num_seconds() as f64 + d.subsec_nanos() as f64 / 1e9).max(0.0)
}

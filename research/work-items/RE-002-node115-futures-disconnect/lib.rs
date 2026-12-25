use futures_channel::mpsc::{channel, Receiver};
use futures_util::{FutureExt, StreamExt};
use std::{future::Future, pin::Pin};
enum Never {}
fn wait(rx: Receiver<Never>) -> impl Future<Output = ()> + Send {
    rx.into_future().map(|_| ())
}
pub fn make() -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(wait(channel::<Never>(1).1))
}

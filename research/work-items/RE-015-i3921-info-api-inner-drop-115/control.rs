#![forbid(unsafe_code)]
use std::{future::Future, hint::black_box, pin::Pin};

// Same frame size and alignment, different obligation before the first poll.
struct AbciStateInfoHandler;

impl AbciStateInfoHandler {
    async fn owned(text: String) -> usize {
        text.len()
    }
}

fn main() {
    let query: Pin<Box<dyn Future<Output = usize>>> =
        Box::pin(AbciStateInfoHandler::owned(black_box(String::new())));
    drop(black_box(query));
}

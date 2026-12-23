//! Restart child at 0x2a91280. The worker and error allocation are supplied
//! separately because the caller only observes a nullable result word.
use std::fmt::{Arguments, Display};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub text: String,
    pub flag: u8,
}

impl Request {
    /// The parent writes 2 immediately after the three formatted string words.
    pub fn restart(text: String) -> Self {
        Self { text, flag: 2 }
    }

    /// The original request survives until the join and error conversion
    /// finish. Only its clone moves to the blocking worker.
    /// Use copyable hooks (function items for the #115 layout) so the
    /// suspended frame needs no additional callback ownership flags.
    pub async fn receive<R, E: Display, J: Future<Output = Result<Option<R>, E>>>(
        self,
        spawn: impl Copy + FnOnce(Request) -> J,
        diagnostic: impl Copy + FnOnce(Arguments<'_>) -> R,
    ) -> Option<R> {
        async fn join<R, E: Display, J: Future<Output = Result<Option<R>, E>>>(
            request: Request,
            name: &'static str,
            spawn: impl Copy + FnOnce(Request) -> J,
            diagnostic: impl Copy + FnOnce(Arguments<'_>) -> R,
        ) -> Option<R> {
            let outcome = spawn(request).await;
            match outcome {
                Ok(value) => value,
                Err(error) => Some(diagnostic(format_args!("{name}: {error}"))),
            }
        }

        async fn prepare<R, E: Display, J: Future<Output = Result<Option<R>, E>>>(
            request: &Request,
            spawn: impl Copy + FnOnce(Request) -> J,
            diagnostic: impl Copy + FnOnce(Arguments<'_>) -> R,
        ) -> Option<R> {
            join(request.clone(), "async_wait_inner", spawn, diagnostic).await
        }
        prepare(&self, spawn, diagnostic).await
    }
}

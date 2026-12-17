use std::{error::Error, future::Future};
type Failure = Box<dyn Error + Send + Sync>;
pub enum Outcome {
    A(u64),
    B(u64),
    C(u64),
    Failed(Failure),
}
#[no_mangle]
pub fn failure(e: Failure) -> std::pin::Pin<Box<dyn Future<Output = Outcome> + Send>> {
    Box::pin(async move { Outcome::Failed(e) })
}

pub struct SchemeMismatch;

impl std::fmt::Display for SchemeMismatch {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("https required but URI was not https")
    }
}

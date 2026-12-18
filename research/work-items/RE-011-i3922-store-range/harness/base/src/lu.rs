use anyhow::Result;
use tokio::task::{spawn_blocking, JoinError};
#[inline(never)]
fn join_error(label: &&str, error: JoinError) -> anyhow::Error {
    anyhow::anyhow!("{}: {error}", *label)
}
pub async fn background<T: Send + 'static>(
    task: impl FnOnce() -> T + Send + 'static,
    label: &str,





































































































) -> Result<T> {




    spawn_blocking(task)
        .await
        .map_err(|error| join_error(&label, error))
}

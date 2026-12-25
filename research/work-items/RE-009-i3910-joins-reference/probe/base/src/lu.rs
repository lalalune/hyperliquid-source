use super::*;
use anyhow::Result;
use tokio::task::spawn_blocking;

#[cold]
#[inline(never)]
pub fn diagnostic(args:std::fmt::Arguments<'_>) -> anyhow::Error {
    match args.as_str() {
        Some(s) => anyhow::Error::msg(s),
        None => anyhow::Error::msg(std::fmt::format(args)),
    }
}

#[inline(never)]
pub fn join_error(label: &&str, error: JoinError) -> anyhow::Error {
    diagnostic(format_args!("{}: {error}", *label))
}


























































































pub async fn background<T: Send + 'static>(
    task: impl FnOnce() -> T + Send + 'static,
    label: &str,
) -> Result<T> {




    spawn_blocking(task)
        .await
        .map_err(|error| join_error(&label, error))
}

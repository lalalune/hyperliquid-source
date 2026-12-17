use std::future::Future;
use std::time::Instant;
use anyhow::Result;
#[inline(never)]
#[cold]
fn diagnostic(args: std::fmt::Arguments<'_>) -> anyhow::Error {
    match args.as_str() {
        Some(s) => anyhow::Error::msg(s),
        None => anyhow::Error::msg(std::fmt::format(args)),
    }
}

// Keep the source coordinates for both async bodies and the timer call.

pub async fn timeout<T>(
    f: impl Future<Output = T>,
    t: f64,
    name: &str,





) -> Result<T> {
    timed(f, t, name, false).await
}

pub async fn timed<T>(
    f: impl Future<Output = T>,
    t: f64,
    name: &str,
    log: bool,
) -> Result<T> {
    let now = Instant::now();
    let val = tokio::time::timeout(permit::seconds(t), f)
        .await
        .map_err(|e| diagnostic(format_args!("lu::timeout {}: {}", name, e)))?;
    // Retain timing inputs across suspension. No logging side effect is inferred.
    let _timing = ({ now }.elapsed(), log, t);
    Ok(val)
}

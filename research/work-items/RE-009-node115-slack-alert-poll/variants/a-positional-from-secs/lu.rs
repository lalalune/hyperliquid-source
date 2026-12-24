use std::future::Future;
use std::time::{Duration, Instant};
use anyhow::{anyhow, Result};

pub async fn timeout<T>(f: impl Future<Output = T>, t: f64, name: &str) -> Result<T> {
    timed(f, t, name, false).await
}

pub async fn timed<T>(f: impl Future<Output = T>, t: f64, name: &str, log: bool) -> Result<T> {
    let now = Instant::now();
    let val = match tokio::time::timeout(Duration::from_secs_f64(t), f).await {
        Ok(v) => v,
        Err(e) => return Err(anyhow!("lu::timeout {}: {}", name, e)),
    };
    let _timing = ({ now }.elapsed(), log, t);
    Ok(val)
}

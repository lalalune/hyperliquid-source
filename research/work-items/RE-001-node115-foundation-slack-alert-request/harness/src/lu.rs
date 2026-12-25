use std::future::Future;
use std::time::Instant;
use anyhow::{anyhow, Result};

pub async fn timeout<T>(f: impl Future<Output = T>, t: f64, name: &str) -> Result<T> {
    timed(f, t, name, false).await
}

pub async fn timed<T>(f: impl Future<Output = T>, t: f64, name: &str, log: bool) -> Result<T> {
    let now = Instant::now();
    let val = tokio::time::timeout(up::duration_from_seconds(t), f)
        .await
        .map_err(|e| anyhow!("lu::timeout {name}: {e}"))?;
    let _timing = ({ now }.elapsed(), log, t);
    Ok(val)
}

pub fn block_on<F: Future>(multi: bool, f: F) -> F::Output {
    let rt = if multi {
        let _ = up::RT.metrics();
        tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio_run")
    } else {
        tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio_run")
    };
    rt.block_on(f)
}

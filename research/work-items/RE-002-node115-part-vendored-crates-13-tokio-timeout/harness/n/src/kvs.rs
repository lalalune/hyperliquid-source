use std::sync::{Arc, Mutex};
pub struct Db(pub Mutex<Vec<u8>>);
pub async fn write_batch(db: Arc<Db>, batch: Option<Box<[u8]>>) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let mut g = db.0.lock().map_err(|e| e.to_string())?;
        if let Some(b) = batch { g.extend_from_slice(&b); }
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}
pub async fn write_batch_3(db: Arc<Db>, batch: Option<Box<[u8]>>) -> Result<[u64; 3], String> {
    tokio::task::spawn_blocking(move || {
        let mut g = db.0.lock().map_err(|e| e.to_string())?;
        if let Some(b) = batch { g.extend_from_slice(&b); }
        Ok([g.len() as u64; 3])
    })
    .await
    .map_err(|e| e.to_string())?
}
pub async fn write_batch_4(db: Arc<Db>, batch: Option<Box<[u8]>>) -> Result<[u64; 4], String> {
    tokio::task::spawn_blocking(move || {
        let mut g = db.0.lock().map_err(|e| e.to_string())?;
        if let Some(b) = batch { g.extend_from_slice(&b); }
        Ok([g.len() as u64; 4])
    })
    .await
    .map_err(|e| e.to_string())?
}
pub async fn write_batch_5(db: Arc<Db>, batch: Option<Box<[u8]>>) -> Result<[u64; 5], String> {
    tokio::task::spawn_blocking(move || {
        let mut g = db.0.lock().map_err(|e| e.to_string())?;
        if let Some(b) = batch { g.extend_from_slice(&b); }
        Ok([g.len() as u64; 5])
    })
    .await
    .map_err(|e| e.to_string())?
}
pub async fn write_batch_6(db: Arc<Db>, batch: Option<Box<[u8]>>) -> Result<[u64; 6], String> {
    tokio::task::spawn_blocking(move || {
        let mut g = db.0.lock().map_err(|e| e.to_string())?;
        if let Some(b) = batch { g.extend_from_slice(&b); }
        Ok([g.len() as u64; 6])
    })
    .await
    .map_err(|e| e.to_string())?
}
pub async fn write_batch_7(db: Arc<Db>, batch: Option<Box<[u8]>>) -> Result<[u64; 7], String> {
    tokio::task::spawn_blocking(move || {
        let mut g = db.0.lock().map_err(|e| e.to_string())?;
        if let Some(b) = batch { g.extend_from_slice(&b); }
        Ok([g.len() as u64; 7])
    })
    .await
    .map_err(|e| e.to_string())?
}
pub async fn write_batch_8(db: Arc<Db>, batch: Option<Box<[u8]>>) -> Result<[u64; 8], String> {
    tokio::task::spawn_blocking(move || {
        let mut g = db.0.lock().map_err(|e| e.to_string())?;
        if let Some(b) = batch { g.extend_from_slice(&b); }
        Ok([g.len() as u64; 8])
    })
    .await
    .map_err(|e| Box::<dyn std::error::Error + Send + Sync>::from(std::io::Error::from(e)).to_string())?
}
pub async fn write_batch_9(db: Arc<Db>, batch: Option<Box<[u8]>>) -> Result<[u64; 9], String> {
    tokio::task::spawn_blocking(move || {
        let mut g = db.0.lock().map_err(|e| e.to_string())?;
        if let Some(b) = batch { g.extend_from_slice(&b); }
        Ok([g.len() as u64; 9])
    })
    .await
    .map_err(|e| e.to_string())?
}

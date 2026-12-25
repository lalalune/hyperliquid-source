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


/// V2(u8) uses byte 1, so the tag is compared as a byte as in the node.
/// Stand-in for the node's 68-variant error enum (byte tag 0..=0x43, drop out of line):
/// Result<Vec<(Box<[u8]>, Box<[u8]>)>, KvErr68> takes 0x44 for Ok, JoinError 0x45, Poll::Pending 0x46.
#[derive(Debug)]
pub enum KvErr68 { V0(String), V1([u64; 8]), V2(u8), V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32, V33, V34, V35, V36, V37, V38, V39, V40, V41, V42, V43, V44, V45, V46, V47, V48, V49, V50, V51, V52, V53, V54, V55, V56, V57, V58, V59, V60, V61, V62, V63, V64, V65, V66, V67 }
pub type KvRows = Vec<(Box<[u8]>, Box<[u8]>)>;
pub async fn read_rows(db: Arc<Db>, batch: Option<Box<[u8]>>) -> Result<Result<KvRows, KvErr68>, String> {
    tokio::task::spawn_blocking(move || {
        let g = db.0.lock().map_err(|e| KvErr68::V0(e.to_string()))?;
        if g.is_empty() { return Err(KvErr68::V67); }
        if g.len() == 1 { return Err(KvErr68::V2(g[0])); }
        let b = batch.ok_or(KvErr68::V1([g.len() as u64; 8]))?;
        Ok(vec![(b.clone(), g.clone().into_boxed_slice())])
    })
    .await
    .map_err(|e| e.to_string())
}

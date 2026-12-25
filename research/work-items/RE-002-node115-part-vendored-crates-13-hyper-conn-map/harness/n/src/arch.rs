//! Stand-ins with the layout of the archive reader tasks in src/node115-db/archive-block/async_reader.rs
//! (BlockReader { prefix: Vec<u8>, db: Arc<_>, kind: DbKind }), for tokio Core::<BlockingTask<F>>::set_stage.
use std::sync::Arc;
pub struct Db2(pub std::sync::Mutex<Vec<u8>>);
#[derive(Clone, Copy, Debug)]
pub enum Kind { A, B, C, D, E, F, G, H }
#[derive(Clone)]
pub struct BlockReader { pub prefix: Vec<u8>, pub db: Arc<Db2>, pub kind: Kind }
#[derive(Debug)]
pub struct Row { pub s: String, pub v: Vec<u64> }
#[derive(Debug)]
pub enum ReaderError { InvalidHeight(u64), DailyLimit(u64), Join(String), RocksDb(String), Decode(String) }
impl BlockReader {
    #[inline(never)]
    pub fn range_query_inclusive(&self, start: u64, end: u64) -> Vec<Row> {
        let g = self.db.0.lock().unwrap();
        (start..=end).map(|i| Row { s: format!("{:?}{}", self.kind, i), v: vec![g.len() as u64; self.prefix.len()] }).collect()
    }
    #[inline(never)]
    pub fn block(&self, height: u64) -> Result<Row, u64> {
        if height > self.prefix.len() as u64 { return Err(height); }
        Ok(Row { s: format!("{:?}", self.kind), v: vec![height] })
    }
}
pub async fn range(reader: BlockReader, start: u64, end: u64) -> Result<Vec<Row>, String> {
    tokio::task::spawn_blocking(move || reader.range_query_inclusive(start, end)).await.map_err(|e| e.to_string())
}
pub async fn block(reader: BlockReader, height: u64) -> Result<Result<Row, ReaderError>, String> {
    tokio::task::spawn_blocking(move || reader.block(height).map_err(ReaderError::InvalidHeight)).await.map_err(|e| e.to_string())
}

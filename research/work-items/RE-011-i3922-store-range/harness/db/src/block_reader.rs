use super::*;
const NAME: &str = "evm_archive_block";
#[derive(Clone)]
pub struct Reader {
    pub bytes: Vec<u8>,
    pub db: Arc<u64>,
    pub flag: u8,
}
#[derive(Debug)]
pub enum ReaderError {
    InvalidHeight(u64),
    DailyLimit(u64),
    Join(anyhow::Error),
    RocksDb(String),
    Decode(String),
}
impl Reader {
    #[inline(never)]
    fn query(&self, lo: u64, hi: u64) -> Vec<Row> {
        // The helper is an opaque boundary. Tests inject row counts or a join failure.
        #[cfg(not(test))]
        {
            std::hint::black_box((self, lo, hi));
            std::hint::black_box(Vec::new())
        }
        #[cfg(test)]
        {
            assert!(lo <= hi);
            assert_ne!(self.flag, u8::MAX, "synthetic worker panic");
            (0..self.flag).map(|_| Row([0; 124])).collect()
        }
    }












    pub async fn range_query_inclusive(self, lo: u64, hi: u64, _context: Extra) -> Result<Vec<Row>, ReaderError> {
        lu::background(
            move || self.query(lo, hi),
            &format!("{} BlockReader::range_query_inclusive", NAME),
        )
        .await
        .map_err(ReaderError::Join)
    }
}

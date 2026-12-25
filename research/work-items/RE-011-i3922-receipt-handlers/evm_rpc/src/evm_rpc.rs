impl Server {
    #[inline(never)]
    fn acquire(&self, extension: u64) -> Result<(Store, IpAddr), StoreError> {
        black_box((self, extension));
        if black_box(false) {
            panic!()
        }
        black_box(Err(StoreError::E02))
    }
// @115 362:104 {
    async fn tx_handler(&self, hash: B256, ext: &u64) -> Result<Option<Reply>, Error> {
        let (s, ip) = self.acquire(*ext)?;
        s.transaction_receipt(hash, Some(ip)).await
    }

// @115 367:111 {
    async fn block_handler(&self, id: Option<BlockId>, ext: &u64) -> Result<Option<Vec<Reply>>, Error> {
        let (s, ip) = self.acquire(*ext)?;
        let n = latest(self.client);
        s.block_receipts(id, n, Some(ip)).await
    }
}

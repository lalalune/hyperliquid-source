// Extension to the batch 5 harness. Only the two Server future destructors
// are measured. Receipt conversion and error payloads remain opaque.
#[derive(Clone, Copy)]
enum BlockId {
    Hash([u8; 32], Option<bool>),
    Number(Tag),
}

impl Server {
    async fn transaction_receipt(&self, hash: [u8; 32], ext: &u64) -> Result<(), StoreError> {
        let (s, o) = self.acquire_store(*ext)?;
        receipt_at(&s, hash, o).await
    }
    async fn block_receipts(&self, id: BlockId, ext: &u64) -> Result<(), StoreError> {
        let (s, o) = self.acquire_store(*ext)?;
        receipts_at(&s, id, self.handle(), o).await
    }
}
async fn receipt_at(s: &Store, hash: [u8; 32], o: Options) -> Result<(), StoreError> {
    receipt_lookup(s, hash, o).await
}
async fn receipt_lookup(s: &Store, hash: [u8; 32], o: Options) -> Result<(), StoreError> {
    let Some((n, i)) = s.position(&{ hash }) else {
        return Ok(());
    };
    let block = s.reader.clone().read_block(n, o).await?;
    black_box((block, i, n));
    Ok(())
}
async fn receipts_at(s: &Store, id: BlockId, h: u64, o: Options) -> Result<(), StoreError> {
    let tag = match id {
        BlockId::Hash(hash, _) => {
            let Some(n) = s.block_height(hash) else {
                return Ok(());
            };
            Tag::Number(n)
        }
        BlockId::Number(n) => n,
    };
    let block = block_read::read_by_number(s, tag, h, o).await?;
    black_box(block);
    Ok(())
}
fn main() {
    baseline();
    let s = black_box(Server(1));
    emit(s.transaction_receipt(black_box([0; 32]), &0));
    emit(s.block_receipts(black_box(BlockId::Number(Tag::Latest)), &0));
}

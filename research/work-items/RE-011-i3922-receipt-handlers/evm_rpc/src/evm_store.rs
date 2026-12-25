// #115. The position lookup and selector feed the same archive reader.
// The server takes a concrete IpAddr. Internal Option<IpAddr> explains
// the observed frame layout without converting the 17-byte payload.
impl Store {
    async fn transaction_receipt(
        &self,
        hash: B256,
        ip: Option<IpAddr>,
// @115 356:109 {
    ) -> Result<Option<Reply>, Error> {
        let Some((tx, meta, row, rows)) = self.find(hash, ip).await? else {
            return Ok(None);
        };
        let out = assemble(&tx, meta, row, &rows)?;
        Ok(Some(out))
    }

    async fn find(
        &self,
        hash: B256,
        ip: Option<IpAddr>,
// @115 368:98 {
    ) -> Result<Option<(Tx, TransactionMeta, Row, Vec<Row>)>, StoreError> {
// @115 369:66 position
        let Some((block_number, index)) = self.by_tx.position(&{ hash }) else {
            return Ok(None);
        };
        let Block { header: block, receipts, .. } = fetch(
            self.blocks.prefix.clone(),
            (self.blocks.db.clone(), self.blocks.flag),
            block_number,
            ip,
        )
        .await?;
        let block_hash = block.hash();
        let base_fee = block.head.header.base_fee_per_gas;
        let excess_blob_gas = block.head.header.excess_blob_gas;
        let timestamp = block.head.header.timestamp;
        let idx = index as usize;
        let Some(tx) = block.into_body().transactions.into_iter().nth(idx) else {
            return Ok(None);
        };
        let rows: Vec<Row> = receipts.into_iter().map(Into::into).collect();
        let Some(row) = rows.get(idx).cloned() else {
            return Ok(None);
        };
        let meta = TransactionMeta {
            tx_hash: *tx.tx_hash(), index, block_hash, block_number,
            base_fee, excess_blob_gas, timestamp,
        };
        Ok(Some((tx, meta, row, rows)))
    }

    async fn block_receipts(
        &self,
        id: Option<BlockId>,
        latest: u64,
        ip: Option<IpAddr>,
// @115 406:45 {
    ) -> Result<Option<Vec<Reply>>, Error> {
        let Some(n) = self.resolve(id, latest) else {
            return Ok(None);
        };
        let Some(Block {
            header: block,
            receipts,
            ..
        }) = self.block_at(Tag::Number(n), latest, ip).await?
        else {
            return Ok(None);
        };
        let block_number = block.head.header.number;
        let base_fee = block.head.header.base_fee_per_gas;
        let block_hash = block.hash();
        let excess_blob_gas = block.head.header.excess_blob_gas;
        let timestamp = block.head.header.timestamp;
        let rows: Vec<Row> = receipts.into_iter().map(Into::into).collect();
        let replies = block
            .into_body()
            .transactions
            .into_iter()
            .zip(&rows)
            .enumerate()
            .map(|(index, (tx, row))| {
                let meta = TransactionMeta {
                    tx_hash: *tx.tx_hash(),
                    index: index as u64,
                    block_hash,
                    block_number,
                    base_fee,
                    excess_blob_gas,
                    timestamp,
                };
                assemble(&tx, meta, row.clone(), &rows)
            })
            .collect::<Result<Vec<_>, _>>();
        replies.map(Some)
    }

    fn resolve(&self, id: Option<BlockId>, latest: u64) -> Option<u64> {
        match id {
// @115 452:61 block_height
            Some(BlockId::Hash(h)) => self.by_hash.block_height(&{ h.block_hash }),
            Some(BlockId::Number(tag)) => height(tag, latest),
            None => Some(latest),
        }
    }

    async fn block_at(
        &self,
        tag: Tag,
        latest: u64,
        ip: Option<IpAddr>,
    ) -> Result<Option<Block>, StoreError> {
        let Some(n) = height(tag, latest) else {
            return Ok(None);
        };
        let b = fetch(
            self.blocks.prefix.clone(),
            (self.blocks.db.clone(), self.blocks.flag),
            n,
            ip,
        )
        .await?;
        Ok(Some(b))
    }
}

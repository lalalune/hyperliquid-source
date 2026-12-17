mod transaction;
use transaction::*;

impl TransactionStore for LocalPermit120 {
    type Handle = u64;
    type Options = Extra17;
    type Response = RpcOk560;
    type Error = RpcErr544;
    #[inline(never)]
    #[track_caller]
    fn position(&self, hash: &[u8; 32]) -> Option<(u64, u64)> {
        if std::hint::black_box(false) {
            panic!("tx");
        }
        std::hint::black_box((self, hash, core::panic::Location::caller()));
        std::hint::black_box(Some((0, 0)))
    }
    #[inline(always)]
    fn block_height(&self, hash: [u8; 32]) -> Option<u64> {
        let bid = Some(BlockId::Hash(RpcBlockHash {
            require_canonical: None,
            block_hash: hash,
        }));
        resolve_block_number(self, &bid, 0)
    }
    fn missing() -> RpcOk560 {
        RpcOk560::V2
    }
    fn by_number(
        &self,
        height: u64,
        index: u64,
        handle: u64,
        extra: Extra17,
    ) -> impl Future<Output = RpcResp560> {
        local_inner_2a0c920(BlockTag::Number(height), self, index, handle, extra)
    }
}

impl TransactionServer for LocalRpcServer {
    type Store = LocalPermit120;
    type AcquireError = LimitErr96;
    fn acquire_store(&self, id: u64) -> Result<(LocalPermit120, Extra17), LimitErr96> {
        self.acquire(id)
    }
    fn handle(&self) -> u64 {
        local_get_handle(self.client)
    }
}

// Construct trait objects to emit the two poll bodies. No future is run.
fn main() {
    use std::hint::black_box;
    type Poller<'a> = Pin<Box<dyn Future<Output = RpcResp560> + Send + 'a>>;
    let server = black_box(LocalRpcServer::default());
    let id = black_box(1);
    let hash = black_box([0; 32]);
    let _: Poller<'_> = black_box(Box::pin(transaction_by_hash(&server, hash, &id)));
    let _: Poller<'_> = black_box(Box::pin(transaction_by_block_hash(
        &server,
        hash,
        black_box(0),
        &id,
    )));

    // Keep the shared store poll and both track_caller locations outlined.
    let p = black_box(LocalPermit120::default());
    let _: Poller<'_> = black_box(Box::pin(local_inner_2a0c920(
        BlockTag::Latest,
        &p,
        0,
        1,
        Extra17::default(),
    )));
    black_box(p.position(&hash));
    black_box(lookup_block_hash(&p.hash_idx, hash));
}

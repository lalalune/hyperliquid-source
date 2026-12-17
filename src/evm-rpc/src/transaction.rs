//! Node #115 transaction lookup polls at 0x2a267a0 and 0x2a29760.
//! Keep the acquired store alive across the inner number/index poll.

use core::future::Future;

/// The hash index and block index have different lookup results.
pub trait TransactionStore {
    type Handle: Copy;
    type Options: Copy;
    type Response;
    type Error;

    #[track_caller]
    fn position(&self, hash: &[u8; 32]) -> Option<(u64, u64)>;
    fn block_height(&self, hash: [u8; 32]) -> Option<u64>;
    fn missing() -> Self::Response;
    fn by_number(
        &self,
        height: u64,
        index: u64,
        handle: Self::Handle,
        options: Self::Options,
    ) -> impl Future<Output = Result<Self::Response, Self::Error>>;
}

pub trait TransactionServer {
    type Store: TransactionStore;
    type AcquireError;

    fn acquire_store(
        &self,
        id: u64,
    ) -> Result<(Self::Store, <Self::Store as TransactionStore>::Options), Self::AcquireError>;
    fn handle(&self) -> <Self::Store as TransactionStore>::Handle;
}

async fn store_by_transaction_hash<S: TransactionStore>(
    store: &S,
    hash: [u8; 32],
    handle: S::Handle,
    options: S::Options,
) -> Result<S::Response, S::Error> {
    // Borrow a temporary copy so the index lookup ends before suspension.
    let (height, index) = match store.position(&{ hash }) {
        Some(pair) => pair,
        None => return Ok(S::missing()),
    };
    store.by_number(height, index, handle, options).await
}

async fn store_by_block_hash<S: TransactionStore>(
    store: &S,
    hash: [u8; 32],
    index: u64,
    handle: S::Handle,
    options: S::Options,
) -> Result<S::Response, S::Error> {
    let Some(height) = store.block_height(hash) else {
        return Ok(S::missing());
    };
    store.by_number(height, index, handle, options).await
}

/// Resolve both coordinates from the transaction hash (0x2a267a0).
pub async fn transaction_by_hash<S: TransactionStore, T: TransactionServer<Store = S>>(
    server: &T,
    hash: [u8; 32],
    request_id: &u64,
) -> Result<S::Response, S::Error>
where
    S::Error: From<T::AcquireError>,
{
    let (store, options) = server.acquire_store(*request_id)?;
    let handle = server.handle();
    store_by_transaction_hash(&store, hash, handle, options).await
}

/// Resolve only the height and preserve the supplied index (0x2a29760).
pub fn transaction_by_block_hash<'a, S: TransactionStore, T: TransactionServer<Store = S>>(
    server: &'a T,
    hash: [u8; 32],
    index: u64,
    request_id: &'a u64,
) -> impl Future<Output = Result<S::Response, S::Error>> + 'a
where
    S::Error: From<T::AcquireError>,
{
    async move {
        // Capture the server and composite lookup key before the request reference.
        let (rpc, block_hash, tx_index) = (server, hash, index);
        let (store, options) = rpc.acquire_store(*request_id)?;
        let handle = rpc.handle();
        store_by_block_hash(&store, block_hash, tx_index, handle, options).await
    }
}

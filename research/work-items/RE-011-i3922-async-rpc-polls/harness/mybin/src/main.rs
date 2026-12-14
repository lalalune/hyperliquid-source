#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room MIT reconstruction of 6 first-party `evm_rpc/src/evm_rpc.rs` async handler
//! `Future::poll` state machines in Linux x86-64 node #115:
//!   - 0x2a23350 (1,418 B): evm_rpc.rs:322:108 + evm_store.rs:245:38 + evm_store.rs:452:61
//!   - 0x2a28300 (1,501 B): evm_rpc.rs:245:49  + evm_store.rs:309:49 + evm_store.rs:452:61
//!   - 0x2a288e0 (  914 B): evm_rpc.rs:254:49
//!   - 0x2a28c80 (1,680 B): evm_rpc.rs:308:110 + evm_store.rs:213:31 + evm_store.rs:452:61
//!   - 0x2a29310 (1,092 B): evm_rpc.rs:317:34
//!   - 0x2a29d30 (  931 B): evm_rpc.rs:357:44

use core::future::Future;
use core::pin::Pin;
use mylib::*;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[repr(C)]
struct LocalPermit120 {
    cap: core::mem::ManuallyDrop<Vec<u8>>,
    pad0: [u64; 2],
    hash_idx: u64,
    rest: [u64; 9],
}
impl Default for LocalPermit120 {
    fn default() -> Self {
        Self {
            cap: core::mem::ManuallyDrop::new(Vec::new()),
            pad0: [0; 2],
            hash_idx: 0,
            rest: [0; 9],
        }
    }
}
impl Drop for LocalPermit120 {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) {
            panic!("pdrop");
        }
        std::hint::black_box(&mut self.rest);
    }
}

#[derive(Clone, Copy)]
enum BlockTag {
    Latest,
    Finalized,
    Safe,
    Earliest,
    Pending,
    Number(u64),
}

#[derive(Clone, Copy)]
#[repr(C)]
struct RpcBlockHash {
    require_canonical: Option<bool>,
    block_hash: [u8; 32],
}

#[derive(Clone, Copy)]
enum BlockId {
    Hash(RpcBlockHash),
    Number(BlockTag),
}

struct LocalInnerDrop26 {
    buf: [u64; 26],
}
impl Drop for LocalInnerDrop26 {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) {
            panic!("idrop26");
        }
        std::hint::black_box(&mut self.buf);
    }
}

#[repr(C)]
struct LocalRpcServer {
    pad: [u8; 0x3d8],
    client: u64,
}
impl Default for LocalRpcServer {
    fn default() -> Self {
        Self {
            pad: [0; 0x3d8],
            client: 0,
        }
    }
}

#[inline(never)]
fn local_get_handle(c: u64) -> u64 {
    if std::hint::black_box(false) {
        panic!("handle");
    }
    std::hint::black_box(c)
}

#[inline(never)]
#[track_caller]
fn lookup_block_hash(idx: &u64, mut hash: [u8; 32]) -> Option<u64> {
    hash[0] ^= 1;
    let loc = core::panic::Location::caller();
    if std::hint::black_box(false) {
        panic!("bh {:?}", loc);
    }
    let _ = std::hint::black_box((idx, &mut hash, loc));
    std::hint::black_box(Some(1))
}

#[inline(always)]
fn resolve_block_number(
    permit: &LocalPermit120,
    block: &Option<BlockId>,
    latest: u64,
) -> Option<u64> {
    match block {
        Some(BlockId::Hash(h)) => {
            let hash = h.block_hash;
            lookup_block_hash(&permit.hash_idx, hash)
        }
        Some(BlockId::Number(tag)) => match *tag {
            BlockTag::Latest | BlockTag::Finalized | BlockTag::Safe => Some(latest),
            BlockTag::Earliest => Some(0),
            BlockTag::Pending => None,
            BlockTag::Number(n) => Some(n),
        },
        None => Some(latest),
    }
}

async fn local_leaf(h: u64) -> u64 {
    core::future::poll_fn(|cx| {
        if std::hint::black_box(false) {
            panic!("leaf");
        }
        std::hint::black_box(cx);
        core::task::Poll::Ready(std::hint::black_box(h))
    })
    .await
}

async fn local_mid_26() -> u64 {
    let b = std::hint::black_box(0u8);
    let guard = LocalInnerDrop26 { buf: [0; 26] };
    let v = local_leaf(0).await;
    std::hint::black_box((b, v, &guard.buf));
    v
}

// Inner evm_store async fns: 0x2a0b330, 0x2a0b970, 0x2a0c2d0, 0x2a0c920
async fn local_inner_2a0b330(
    arg: BlockTag,
    permit: &LocalPermit120,
    handle: u64,
    flag: bool,
    extra: Extra17,
) -> RpcResp960 {
    std::hint::black_box((arg, permit, handle, flag, extra));
    let v = local_mid_26().await;
    std::hint::black_box(v);
    Ok(std::hint::black_box(RpcOk3::default()))
}

async fn local_inner_2a0b970(
    arg: BlockTag,
    permit: &LocalPermit120,
    client_ref: &u64,
    handle: u64,
    extra: Extra17,
) -> RpcResp56OptVec {
    std::hint::black_box((arg, permit, handle, extra));
    let v = local_mid_26().await;
    std::hint::black_box((v, client_ref));
    Ok(std::hint::black_box(Some(VecPayload24::default())))
}

async fn local_inner_2a0c2d0(
    arg: BlockTag,
    permit: &LocalPermit120,
    handle: u64,
    extra: Extra17,
) -> Result<OptU256, StoreErr96> {
    std::hint::black_box((arg, permit, handle, extra));
    let v = local_mid_26().await;
    std::hint::black_box(v);
    if std::hint::black_box(false) {
        Err(std::hint::black_box(StoreErr96::default()))
    } else {
        Ok(std::hint::black_box(Some([0; 4])))
    }
}

async fn local_inner_2a0c920(
    arg: BlockTag,
    permit: &LocalPermit120,
    index: u64,
    handle: u64,
    extra: Extra17,
) -> RpcResp560 {
    std::hint::black_box((arg, permit, handle, extra));
    let v = local_mid_26().await;
    std::hint::black_box((v, index));
    Ok(std::hint::black_box(RpcOk560::default()))
}

// Single-caller evm_store hash-resolution wrappers (inlined by LLVM into outer polls)
async fn store_get_block_by_hash(
    hash: [u8; 32],
    permit: &LocalPermit120,
    handle: u64,
    flag: bool,
    extra: Extra17,
) -> RpcResp960 {
    let height = {
        let bid = Some(BlockId::Hash(RpcBlockHash {
            require_canonical: None,
            block_hash: hash,
        }));
        resolve_block_number(permit, &bid, 0)
    };
    let Some(height) = height else {
        return Ok(RpcOk3::V2);
    };
    local_inner_2a0b330(BlockTag::Number(height), permit, handle, flag, extra).await
}

async fn store_get_block_receipts_vec_by_hash(
    hash: [u8; 32],
    permit: &LocalPermit120,
    client_ref: &u64,
    handle: u64,
    extra: Extra17,
) -> RpcResp56OptVec {
    let height = {
        let bid = Some(BlockId::Hash(RpcBlockHash {
            require_canonical: None,
            block_hash: hash,
        }));
        resolve_block_number(permit, &bid, 0)
    };
    let Some(height) = height else {
        return Ok(None);
    };
    local_inner_2a0b970(BlockTag::Number(height), permit, client_ref, handle, extra).await
}

async fn store_get_block_tx_count_by_hash(
    hash: [u8; 32],
    permit: &LocalPermit120,
    handle: u64,
    extra: Extra17,
) -> Result<OptU256, StoreErr96> {
    let height = {
        let bid = Some(BlockId::Hash(RpcBlockHash {
            require_canonical: None,
            block_hash: hash,
        }));
        resolve_block_number(permit, &bid, 0)
    };
    let Some(height) = height else {
        return Ok(None);
    };
    local_inner_2a0c2d0(BlockTag::Number(height), permit, handle, extra).await
}

impl LocalRpcServer {
    #[inline(never)]
    fn acquire(&self, id: u64) -> Result<(LocalPermit120, Extra17), LimitErr96> {
        if std::hint::black_box(false) {
            panic!("acq");
        }
        let p = std::hint::black_box(self);
        if std::hint::black_box(p.pad[0] as u64 == id) {
            Err(std::hint::black_box(LimitErr96::default()))
        } else {
            Ok((LocalPermit120::default(), Extra17::default()))
        }
    }

    async fn __rpc_2a23350(&self, hash: [u8; 32], flag: bool, ctx: &EvmReqCtx) -> RpcResp960 {
        let (permit, extra) = self.acquire(ctx.id)?;
        let h = local_get_handle(self.client);
        store_get_block_by_hash(hash, &permit, h, flag, extra).await
    }

    async fn __rpc_2a28300(&self, hash: [u8; 32], ctx: &EvmReqCtx) -> RpcResp56OptVec {
        let (permit, extra) = self.acquire(ctx.id)?;
        let h = local_get_handle(self.client);
        store_get_block_receipts_vec_by_hash(hash, &permit, &self.client, h, extra).await
    }

    async fn __rpc_2a288e0(&self, arg: BlockTag, ctx: &EvmReqCtx) -> RpcResp56OptVec {
        let (permit, extra) = self.acquire(ctx.id)?;
        let h = local_get_handle(self.client);
        local_inner_2a0b970(arg, &permit, &self.client, h, extra).await
    }

    async fn __rpc_2a28c80(&self, hash: [u8; 32], ctx: &EvmReqCtx) -> RpcResp56U256 {
        let (permit, extra) = self.acquire(ctx.id)?;
        let h = local_get_handle(self.client);
        store_get_block_tx_count_by_hash(hash, &permit, h, extra)
            .await
            .map_err(Into::into)
    }

    async fn __rpc_2a29310(&self, arg: BlockTag, ctx: &EvmReqCtx) -> RpcResp56U256 {
        let (permit, extra) = self.acquire(ctx.id)?;
        let h = local_get_handle(self.client);
        local_inner_2a0c2d0(arg, &permit, h, extra)
            .await
            .map_err(Into::into)
    }

    async fn __rpc_2a29d30(&self, arg: BlockTag, index: u64, ctx: &EvmReqCtx) -> RpcResp560 {
        let (permit, extra) = self.acquire(ctx.id)?;
        let h = local_get_handle(self.client);
        local_inner_2a0c920(arg, &permit, index, h, extra).await
    }

    #[inline(never)]
    fn rpc_2a23350<'a>(
        &'a self,
        hash: [u8; 32],
        flag: bool,
        ctx: &'a EvmReqCtx,
    ) -> Pin<Box<dyn Future<Output = RpcResp960> + Send + 'a>> {
        Box::pin(self.__rpc_2a23350(hash, flag, ctx))
    }

    #[inline(never)]
    fn rpc_2a28300<'a>(
        &'a self,
        hash: [u8; 32],
        ctx: &'a EvmReqCtx,
    ) -> Pin<Box<dyn Future<Output = RpcResp56OptVec> + Send + 'a>> {
        Box::pin(self.__rpc_2a28300(hash, ctx))
    }

    #[inline(never)]
    fn rpc_2a288e0<'a>(
        &'a self,
        arg: BlockTag,
        ctx: &'a EvmReqCtx,
    ) -> Pin<Box<dyn Future<Output = RpcResp56OptVec> + Send + 'a>> {
        Box::pin(self.__rpc_2a288e0(arg, ctx))
    }

    #[inline(never)]
    fn rpc_2a28c80<'a>(
        &'a self,
        hash: [u8; 32],
        ctx: &'a EvmReqCtx,
    ) -> Pin<Box<dyn Future<Output = RpcResp56U256> + Send + 'a>> {
        Box::pin(self.__rpc_2a28c80(hash, ctx))
    }

    #[inline(never)]
    fn rpc_2a29310<'a>(
        &'a self,
        arg: BlockTag,
        ctx: &'a EvmReqCtx,
    ) -> Pin<Box<dyn Future<Output = RpcResp56U256> + Send + 'a>> {
        Box::pin(self.__rpc_2a29310(arg, ctx))
    }

    #[inline(never)]
    fn rpc_2a29d30<'a>(
        &'a self,
        arg: BlockTag,
        index: u64,
        ctx: &'a EvmReqCtx,
    ) -> Pin<Box<dyn Future<Output = RpcResp560> + Send + 'a>> {
        Box::pin(self.__rpc_2a29d30(arg, index, ctx))
    }
}

fn main() {
    let lrpc = std::hint::black_box(LocalRpcServer::default());
    let ectx = std::hint::black_box(EvmReqCtx { id: 1 });
    let bt = std::hint::black_box(BlockTag::Latest);
    let h32 = std::hint::black_box([0u8; 32]);
    let _ = std::hint::black_box(lrpc.rpc_2a23350(h32, std::hint::black_box(false), &ectx));
    let _ = std::hint::black_box(lrpc.rpc_2a28300(h32, &ectx));
    let _ = std::hint::black_box(lrpc.rpc_2a288e0(bt, &ectx));
    let _ = std::hint::black_box(lrpc.rpc_2a28c80(h32, &ectx));
    let _ = std::hint::black_box(lrpc.rpc_2a29310(bt, &ectx));
    let _ = std::hint::black_box(lrpc.rpc_2a29d30(bt, std::hint::black_box(0), &ectx));
    // Secondary call sites keep single-use inner futures and #[track_caller] ABI outlined
    let p = std::hint::black_box(LocalPermit120::default());
    let _: Pin<Box<dyn Future<Output = RpcResp960> + '_>> = std::hint::black_box(Box::pin(
        local_inner_2a0b330(bt, &p, 1, false, Extra17::default()),
    ));
    let _: Pin<Box<dyn Future<Output = RpcResp560> + '_>> = std::hint::black_box(Box::pin(
        local_inner_2a0c920(bt, &p, 0, 1, Extra17::default()),
    ));
    if std::hint::black_box(false) {
        let _ = std::hint::black_box(lookup_block_hash(&p.hash_idx, h32));
    }
}

#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::future::Future;
use core::pin::Pin;
use mylib::*;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

struct LocalHandler {
    inner: AbciStateInfoHandler,
}

macro_rules! def_bp_local {
    ($name:ident, $inner:ident, $A:ty, $R:ty) => {
        #[inline(never)]
        fn $name<'a>(&'a self, arg: $A, ctx: &'a str) -> Pin<Box<dyn Future<Output = $R> + Send + 'a>> {
            Box::pin(async move {
                if let Some(__ret) = None::<$R> { #[allow(unreachable_code)] return __ret; }
                let __self = &self.inner;
                let _g = NoopGuard(false);
                let arg = arg;
                let ctx = ctx;
                let __ret: $R = { __self.$inner(arg, ctx).await };
                #[allow(unreachable_code)]
                __ret
            })
        }
    };
}

macro_rules! def_bp_str_local {
    ($name:ident, $inner:ident, $A:ty, $R:ty) => {
        #[inline(never)]
        fn $name<'a>(&'a self, arg: $A, ctx: ReqCtxPP) -> Pin<Box<dyn Future<Output = $R> + Send + 'a>> {
            Box::pin(async move {
                if let Some(__ret) = None::<$R> { #[allow(unreachable_code)] return __ret; }
                let __self = &self.inner;
                let arg = arg;
                let ctx = ctx;
                let __ret: $R = { AbciStateInfoHandler::$inner(arg, ctx, __self).await };
                #[allow(unreachable_code)]
                __ret
            })
        }
    };
}

impl LocalHandler {
    #[inline(never)]
    fn bp_0<'a>(&'a self, ctx: &'a str) -> Pin<Box<dyn Future<Output = u64> + Send + 'a>> {
        Box::pin(async move {
            if let Some(__ret) = None::<u64> { #[allow(unreachable_code)] return __ret; }
            let __self = &self.inner;
            let _g = NoopGuard(false);
            let ctx = ctx;
            let __ret: u64 = { __self.q_bp_0(ctx).await };
            #[allow(unreachable_code)]
            __ret
        })
    }

    def_bp_local!(bp_bool, q_bp_bool, bool, u64);
    def_bp_local!(bp_u64, q_bp_u64, u64, u64);
    def_bp_local!(bp_a20, q_bp_a20, A20, u64);
    def_bp_local!(bp_e21, q_bp_e21, E21, u64);
    def_bp_local!(bp_a40, q_bp_a40, A40, u64);

    #[inline(never)]
    fn bp_a9b<'a>(&'a self, arg: A9B, ctx: ReqCtxPlain) -> Pin<Box<dyn Future<Output = u64> + Send + 'a>> {
        Box::pin(async move {
            if let Some(__ret) = None::<u64> { #[allow(unreachable_code)] return __ret; }
            let __self = &self.inner;
            let _g = NoopGuard(false);
            let arg = arg;
            let ctx = ctx;
            let __ret: u64 = { __self.q_bp_a9b(arg, ctx).await };
            #[allow(unreachable_code)]
            __ret
        })
    }

    def_bp_str_local!(bp_str, q_bp_str, String, InfoResp112);
    def_bp_str_local!(bp_str24, q_bp_str24, (String, [u64; 3]), InfoResp112);
    def_bp_str_local!(bp_s64d, q_bp_s64d, S64Drop, RUnit);

    #[inline(never)]
    fn bp_len100_u32_r128<'a>(
        &'a self,
        arg: String,
        ctx: &'a str,
        extra: u32,
    ) -> Pin<Box<dyn Future<Output = Res128> + Send + 'a>> {
        Box::pin(async move {
            if let Some(__ret) = None::<Res128> { #[allow(unreachable_code)] return __ret; }
            let __self = &self.inner;
            let _g = NoopGuard(false);
            let __ret: Res128 = {
                if arg.len() > 100 {
                    Res128::Err(InfoResp112::V344)
                } else {
                    __self.inner_outer_str_u32(arg, extra, ctx).await
                }
            };
            #[allow(unreachable_code)]
            __ret
        })
    }

    #[inline(never)]
    async fn dispatch_all(&self, kind: u32, s: &str, cp: ReqCtxPP) -> u64 {
        match kind {
            0 => self.bp_0(s).await,
            1 => self.bp_bool(std::hint::black_box(false), s).await,
            2 => self.bp_u64(std::hint::black_box(0), s).await,
            3 => self.bp_a20(std::hint::black_box(A20::default()), s).await,
            4 => self.bp_e21(std::hint::black_box(E21::default()), s).await,
            5 => self.bp_a40(std::hint::black_box(A40::default()), s).await,
            6 => self.bp_a9b(std::hint::black_box(A9B::default()), std::hint::black_box(ReqCtxPlain::default())).await,
            7 => { let _ = std::hint::black_box(self.bp_str(std::hint::black_box(String::new()), cp).await); 1 }
            8 => { let _ = std::hint::black_box(self.bp_str24(std::hint::black_box((String::new(), [0; 3])), cp).await); 2 }
            9 => { let _ = std::hint::black_box(self.bp_len100_u32_r128(std::hint::black_box(String::new()), s, std::hint::black_box(0)).await); 5 }
            _ => { let _ = std::hint::black_box(self.bp_s64d(std::hint::black_box(S64Drop::default()), cp).await); 3 }
        }
    }
}

// --- evm_rpc/src/evm_rpc.rs handler (0x2a24880 = 856 B) ---
struct LocalPermit120 {
    cap: core::mem::ManuallyDrop<Vec<u8>>,
    rest: [u64; 12],
}
impl Default for LocalPermit120 {
    fn default() -> Self {
        Self {
            cap: core::mem::ManuallyDrop::new(Vec::new()),
            rest: [0; 12],
        }
    }
}
impl Drop for LocalPermit120 {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) { panic!("pdrop"); }
        std::hint::black_box(&mut self.rest);
    }
}

#[derive(Clone, Copy)]
enum BlockTag {
    Number(u64),
    Latest,
    Safe,
    Finalized,
    Pending,
    Earliest,
}

struct LocalInnerDrop26 {
    buf: [u64; 26],
}
impl Drop for LocalInnerDrop26 {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) { panic!("idrop26"); }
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
        Self { pad: [0; 0x3d8], client: 0 }
    }
}

#[inline(never)]
fn local_get_handle(c: u64) -> u64 {
    if std::hint::black_box(false) { panic!("handle"); }
    std::hint::black_box(c)
}

async fn local_leaf(h: u64) -> u64 {
    core::future::poll_fn(|cx| {
        if std::hint::black_box(false) { panic!("leaf"); }
        std::hint::black_box(cx);
        core::task::Poll::Ready(std::hint::black_box(h))
    }).await
}

async fn local_mid_330() -> u64 {
    let b = std::hint::black_box(0u8);
    let guard = LocalInnerDrop26 { buf: [0; 26] };
    let v = local_leaf(0).await;
    std::hint::black_box((b, v, &guard.buf));
    v
}

async fn local_inner_2a0b330(
    arg: BlockTag,
    permit: &LocalPermit120,
    handle: u64,
    flag: bool,
    extra: Extra17,
) -> RpcResp960 {
    std::hint::black_box((arg, permit, handle, flag, extra));
    let v = local_mid_330().await;
    std::hint::black_box(v);
    Ok(std::hint::black_box(RpcOk3::default()))
}

impl LocalRpcServer {
    #[inline(never)]
    fn acquire(&self, id: u64) -> Result<(LocalPermit120, Extra17), LimitErr96> {
        if std::hint::black_box(false) { panic!("acq"); }
        let p = std::hint::black_box(self);
        if std::hint::black_box(p.pad[0] as u64 == id) {
            Err(std::hint::black_box(LimitErr96::default()))
        } else {
            Ok((LocalPermit120::default(), Extra17::default()))
        }
    }

    async fn __rpc_2a24880(&self, arg: BlockTag, flag: bool, ctx: &EvmReqCtx) -> RpcResp960 {
        let (permit, extra) = self.acquire(ctx.id)?;
        let h = local_get_handle(self.client);
        local_inner_2a0b330(arg, &permit, h, flag, extra).await
    }

    #[inline(never)]
    fn rpc_2a24880<'a>(
        &'a self,
        arg: BlockTag,
        flag: bool,
        ctx: &'a EvmReqCtx,
    ) -> Pin<Box<dyn Future<Output = RpcResp960> + Send + 'a>> {
        Box::pin(self.__rpc_2a24880(arg, flag, ctx))
    }
}

fn main() {
    let h = LocalHandler {
        inner: AbciStateInfoHandler {
            inner: Box::new(InnerState::default()),
        },
    };
    let s = std::hint::black_box("req");
    let cp = std::hint::black_box(ReqCtxPP::default());
    let _ = std::hint::black_box(h.inner.drive_direct(s, std::hint::black_box(false)));
    let _ = std::hint::black_box(h.inner.drive_direct_2(s, std::hint::black_box(false)));
    let lrpc = std::hint::black_box(LocalRpcServer::default());
    let ectx = std::hint::black_box(EvmReqCtx { id: 1 });
    let bt = std::hint::black_box(BlockTag::Latest);
    let _ = std::hint::black_box(lrpc.rpc_2a24880(bt, std::hint::black_box(false), &ectx));
    let _: Pin<Box<dyn Future<Output = RpcResp960> + '_>> = std::hint::black_box(Box::pin(
        local_inner_2a0b330(bt, &LocalPermit120::default(), 1, false, Extra17::default()),
    ));
    let _: Pin<Box<dyn Future<Output = u64> + '_>> =
        std::hint::black_box(Box::pin(h.dispatch_all(std::hint::black_box(0), s, cp)));
    if std::hint::black_box(false) {
        h.inner.anti_all();
    }
}

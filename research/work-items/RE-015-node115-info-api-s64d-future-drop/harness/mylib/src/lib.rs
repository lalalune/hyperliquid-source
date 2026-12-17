//! Minimal model of the info-api boxed request future whose destructor is #115 0x29efee0 (MIT).
//! Only the future layout matters for the destructor: the argument (a String-carrying enum with two
//! dataless variants, a String and 16 plain bytes), the context pair, the self borrow and the
//! awaited inner boxed future. Type and method names are inferred stand-ins.
use core::future::Future;
use core::pin::Pin;

pub enum Tri { A, B, S(String) }
pub struct Arg(pub Tri, pub String, pub [u64; 2]);
pub struct ReqCtxPP(pub &'static u8, pub &'static u8);

pub struct Inner(pub u64);
impl Inner {
    #[inline(never)]
    pub fn q<'a>(&'a self, arg: Arg, ctx: ReqCtxPP) -> Pin<Box<dyn Future<Output = u64> + Send + 'a>> {
        Box::pin(async move {
            let n = arg.2[0] + *ctx.0 as u64 + self.0;
            std::hint::black_box(&arg);
            n
        })
    }
}
pub struct Handler { pub inner: Inner }
impl Handler {
    #[inline(never)]
    pub fn bp<'a>(&'a self, arg: Arg, ctx: ReqCtxPP) -> Pin<Box<dyn Future<Output = u64> + Send + 'a>> {
        Box::pin(async move {
            if let Some(__ret) = None::<u64> { #[allow(unreachable_code)] return __ret; }
            let __self = &self.inner;
            let arg = arg;
            let ctx = ctx;
            let __ret: u64 = { __self.q(arg, ctx).await };
            #[allow(unreachable_code)]
            __ret
        })
    }
}

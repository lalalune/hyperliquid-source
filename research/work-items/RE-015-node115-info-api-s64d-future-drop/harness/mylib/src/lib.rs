//! Minimal model of five boxed info-api request futures whose destructors are #115 0x29efee0 (outer),
//! 0x29ee240, 0x29e1380, 0x29e1d20 and 0x29efbf0 (inner async blocks) (MIT).
//! Only the future layouts matter for the destructors: the owned argument (a String-carrying enum with
//! two dataless variants plus a String and 16 plain bytes, or a String with 0, 8 or 20 plain bytes),
//! the context pair, the self borrow and, for the outer future, the awaited inner boxed future.
//! Type and method names are inferred stand-ins.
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
            let n = arg.2[0] + *ctx.0 as u64 + *ctx.1 as u64 + self.0;
            std::hint::black_box(&arg);
            n
        })
    }
}
macro_rules! def_inner_str {
    ($name:ident, $A:ty, $use:expr) => {
        impl Inner {
            #[inline(never)]
            pub fn $name<'a>(arg: $A, ctx: ReqCtxPP, this: &'a Self) -> Pin<Box<dyn Future<Output = u64> + Send + 'a>> {
                Box::pin(async move {
                    let n = $use(&arg) + *ctx.0 as u64 + *ctx.1 as u64 + this.0;
                    std::hint::black_box(&arg);
                    n
                })
            }
        }
    };
}
def_inner_str!(q_str, String, |a: &String| a.len() as u64);
def_inner_str!(q_str_u64, (String, u64), |a: &(String, u64)| a.0.len() as u64 + a.1);
def_inner_str!(q_str_a20, (String, [u8; 20]), |a: &(String, [u8; 20])| a.0.len() as u64 + a.1[0] as u64);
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

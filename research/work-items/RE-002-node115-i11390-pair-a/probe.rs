// MIT. Compile-only model of the two nested futures. Hooks are deliberately
// undefined. Only the outer drop glue and its metadata are compared.
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

#[allow(dead_code)]
pub struct Config([u64; 18]);

// An 88-byte, align-8 capture with its niche at the front. This is a
// layout stand-in, not a proposed field decomposition of http::Uri.
#[repr(C)]
struct Uri([bool; 8], [u64; 10]);

// Model the largest suspended payload. The alternate size corresponds to
// the earlier 3392-byte boxed future, keeping all other choices fixed.
const WORDS: usize = if cfg!(small) { 386 } else { 430 };
#[allow(dead_code)]
struct Resolve([u64; 16]);
#[allow(dead_code)]
struct Connect([u64; WORDS]);

extern "Rust" {
    fn release_config(v: &mut Config);
    fn release_uri(v: &mut Uri);
    fn cancel_resolve(v: &mut Resolve);
    fn cancel_connect(v: &mut Connect);
    fn poll_resolve(v: Pin<&mut Resolve>, cx: &mut Context<'_>) -> Poll<()>;
    fn poll_connect(v: Pin<&mut Connect>, cx: &mut Context<'_>) -> Poll<()>;
    fn port(v: &mut Arc<Config>, dst: &Uri) -> u16;
    fn needs_resolution(dst: &Uri) -> bool;
    fn finish(v: &Arc<Config>, port: u16, dst: &Uri);
}

// Keep the inner destructors as distinct, out-of-line, unwindable calls.
macro_rules! cleanup {
    ($ty:ident, $hook:ident) => {
        impl $ty {
            #[inline(never)]
            fn clean(&mut self) {
                unsafe { $hook(self) }
            }
        }
        impl Drop for $ty {
            fn drop(&mut self) {
                self.clean()
            }
        }
    };
}
cleanup!(Config, release_config);
cleanup!(Uri, release_uri);
cleanup!(Resolve, cancel_resolve);
cleanup!(Connect, cancel_connect);

impl Future for Resolve {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        unsafe { poll_resolve(self, cx) }
    }
}
impl Future for Connect {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        unsafe { poll_connect(self, cx) }
    }
}

// Models the observed clearing of the cleanup byte before releasing the
// active URI. Its original owner is unknown.
struct CleanupFlag(u8);
impl Drop for CleanupFlag {
    fn drop(&mut self) {
        self.0 = 0;
    }
}

async fn inner(config: &mut Arc<Config>, uri: Uri) {
    let port = unsafe { port(config, &uri) };
    let opts = &*config;
    let _flag = CleanupFlag(1);
    if unsafe { needs_resolution(&uri) } {
        Resolve([0; 16]).await;
    }
    Connect([0; WORDS]).await;
    unsafe { finish(opts, port, &uri) }
}

#[no_mangle]
fn make(mut config: Arc<Config>, uri: Uri) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(async move { inner(&mut config, uri).await })
}

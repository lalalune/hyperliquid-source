use std::sync::Arc;
pub mod timing {
    use std::time::Duration;
    pub async fn sleep_secs(secs: f64) {
        let s = secs;
        if s == 0.0 {
            return;
        }
        sleep_inner(s).await;
        drop(s);
    }

    pub async fn sleep_inner(secs: f64) {
        tokio::time::sleep(Duration::from_secs_f64(secs)).await
    }

}
use timing::{sleep_secs, sleep_inner};

pub struct Big(pub Vec<u64>, pub [u64; 2]);
impl Drop for Big {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&self.0);
    }
}

pub struct Big2(pub Vec<u64>, pub [u64; 2]);
impl Drop for Big2 {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&self.1);
    }
}

#[repr(u8)]
pub enum Request {
    Run { addr: [u8; 20], a: Arc<nrctx::A>, b: Arc<nrctx::B>, c: Cc, d: Dd },
    Skip,
}

pub struct Cc(pub std::collections::BTreeMap<u64, String>, pub u64, pub u64);
pub struct Dd(pub std::collections::BTreeMap<u32, Vec<u8>>, pub u64, pub u64);

pub use nrctx::{Ctx, Lock};

pub enum Name {
    Static(&'static str),
    Other(&'static str),
}

#[track_caller]
#[inline(never)]
fn with_lock<R>(lock: &Lock, f: impl FnOnce(&mut u64) -> R, flag: bool) -> R {
    let loc = std::panic::Location::caller();
    std::hint::black_box((loc, flag));
    let mut g = lock.0.lock().unwrap();
    f(&mut g)
}

#[inline(never)]
fn work(g: &mut u64, ctx: &Ctx, addr: &u32, req: &Request, name: &Name) {
    std::hint::black_box((g, ctx, addr, req, name));
}

fn node_disabler(request: Request, owner: Arc<Ctx>, addr: u32) -> impl std::future::Future<Output = ()> {
    async move {
        loop {
            {
                let ctx = &*owner;
                let name = Name::Static("node_disabler");
                with_lock(&ctx.lock, |g| work(g, ctx, &addr, &request, &name), false);
            }
            sleep_secs(10.0).await;
        }
    }
}

pub async fn user_a(x: &std::sync::atomic::AtomicU64) {
    loop {
        x.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        sleep_secs(10.0).await;
    }
}
pub async fn user_b(x: &std::sync::atomic::AtomicU64) {
    loop {
        x.fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        sleep_secs(1.0).await;
        sleep_inner(2.0).await;
    }
}
pub async fn user_c(x: &std::sync::atomic::AtomicU64) {
    loop {
        x.fetch_add(3, std::sync::atomic::Ordering::Relaxed);
        sleep_secs(3.0).await;
        sleep_inner(4.0).await;
    }
}
pub fn spawn_all(rt: &tokio::runtime::Runtime, x: &'static std::sync::atomic::AtomicU64, r: Request, o: Arc<Ctx>) {
    rt.spawn(user_a(x));
    rt.spawn(user_b(x));
    rt.spawn(user_c(x));
    rt.spawn(node_disabler(r, o, 7));
}

#![allow(dead_code)]
use std::future::Future;
use std::hint::black_box;
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../base/src/lu.rs"]
mod lu;

// Only the field at +0x90 is addressed by this poll.
#[repr(C)]
pub struct Limiter {
    pools: [Arc<Semaphore>; 2],
    timeouts: [f64; 2],
    pad: [u64; 14],
    id: Mutex<()>,
}
struct Site(&'static str, u32);

// An out-of-line scope with caller tracking and a possible unwind.
#[track_caller]
#[inline(never)]
#[no_mangle]
fn scoped(id: &Mutex<()>, (l, alt, site): (&Limiter, &bool, &Site), other: bool)
    -> (Arc<Semaphore>, f64)
{
    black_box((std::panic::Location::caller(), other, site));
    let _guard = id.lock().unwrap();
    let i = usize::from(*alt);
    (l.pools[i].clone(), l.timeouts[i])
}

#[repr(align(16))]
pub enum Error {
    Payload([u8; 80]), Text(String),
    E2, E3, E4, E5, E6, E7, E8, E9, E10, E11,
    E12, E13, E14, E15, E16, E17, E18, E19, E20,
    E21, E22, E23, E24, E25, E26, E27, E28, E29,
    E30, E31, E32, E33, E34, E35, E36, E37, Busy, Db(String),
}

// Spacing preserves the observed panic and scope coordinates.











pub async fn acquire(l: &Limiter, alt: bool) -> Result<(OwnedSemaphorePermit, f64), Error>                    {
    let (pool,t)={let site=Site(file!(),line!());scoped(&l.id, (l, &alt, &site), false)};
    let permit = lu::timeout(pool.acquire_owned(), t, "evm_rpc_expensive_call_permit")
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(Error::Busy)?;
    Ok((permit, t))
}

#[inline(never)]
fn drive(l:&Limiter,b:bool,cx:&mut std::task::Context<'_>)->bool {
    std::pin::pin!(acquire(l,b)).poll(cx).is_pending()
}
#[inline(never)]
fn second(l:&Limiter,b:bool,cx:&mut std::task::Context<'_>)->bool {
    std::pin::pin!(acquire(l,b)).poll(cx).is_ready()
}
fn main(){black_box((drive as *const (),second as *const ()));}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    fn limiter() -> Limiter {
        Limiter {
            pools: [1, 0].map(|n| Arc::new(Semaphore::new(n))),
            timeouts: [1.25, 0.5],
            pad: [0; 14],
            id: Mutex::new(()),
        }
    }

    #[test]
    fn pools_and_release() {
        let l = limiter();
        assert_eq!(std::mem::offset_of!(Limiter, id), 0x90);
        tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap().block_on(async {
            let (permit, t) = acquire(&l, false).await.ok().unwrap();
            assert_eq!(t, 1.25);
            assert_eq!(l.pools[0].available_permits(), 0);
            drop(permit);
            assert_eq!(l.pools[0].available_permits(), 1);
            l.pools[1].add_permits(1);
            let (_, t) = acquire(&l, true).await.ok().unwrap();
            assert_eq!(t, 0.5);
            l.pools[1].close();
            assert!(matches!(acquire(&l, true).await, Err(Error::Busy)));
        });
    }

    #[test]
    fn cancel_then_expire() {
        let mut l = limiter();
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        {
            let _guard = rt.enter();
            let f = std::pin::pin!(acquire(&l, true));
            assert!(matches!(f.poll(&mut Context::from_waker(Waker::noop())), Poll::Pending));
            assert_eq!(Arc::strong_count(&l.pools[1]), 2);
        }
        assert_eq!(Arc::strong_count(&l.pools[1]), 1);
        l.timeouts[1] = 0.0;
        assert!(matches!(rt.block_on(acquire(&l, true)), Err(Error::Busy)));
        assert_eq!(Arc::strong_count(&l.pools[1]), 1);
    }
}

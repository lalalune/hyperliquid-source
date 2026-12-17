//! Source forms tried for the inner delay poll at 0x5a2f760. Never polled.
//! Copy over src/timer.rs in a scratch copy of the listen-bind probe.
use std::{future::Future, hint::black_box, time::Duration};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn poll<F: Future>(_: &F) -> *const () {
    F::poll as *const ()
}

trait ToDuration {
    fn convert(self) -> Duration;
}

impl ToDuration for f64 {
    fn convert(self) -> Duration {
        Duration::from_secs_f64(self)
    }
}

macro_rules! form {
    ($name:ident, [$($g:tt)*], $t:ty, |$s:ident| $body:block) => {
        mod $name {
            use super::*;
            pub async fn inner<$($g)*>($s: $t) $body
            pub fn root(seconds: f64) -> *const () {
                poll(&inner(seconds))
            }
        }
    };
}

form!(plain, [], f64, |s| { tokio::time::sleep(Duration::from_secs_f64(s)).await; });
form!(binding, [], f64, |s| { let d = Duration::from_secs_f64(s); tokio::time::sleep(d).await; });
form!(future, [], f64, |s| { let f = tokio::time::sleep(Duration::from_secs_f64(s)); f.await; });
form!(outside, [D: ToDuration], D, |s| { tokio::time::sleep(s.convert()).await; });
form!(generic, [D: Into<f64>], D, |s| { tokio::time::sleep(Duration::from_secs_f64(s.into())).await; });

fn main() {
    for root in [plain::root, binding::root, future::root, outside::root, generic::root] {
        black_box(root as *const ());
    }
}

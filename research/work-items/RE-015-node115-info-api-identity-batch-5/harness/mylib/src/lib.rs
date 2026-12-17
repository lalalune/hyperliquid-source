#![forbid(unsafe_code)]
//! Two queries in sequence: the second runs only when the first reply names a follow-up id.
use myinner::{respond, BoxFuture, Combined, Handler, Query, State};
use std::hint::black_box;

pub struct Outer {
    inner: Handler,
}

impl Outer {
    async fn combined(&self, id: u64, flag: bool, label: &str) -> Option<Combined> {
        let (body, stamp) = self.inner.first(Query { id, flag }, label).await?;
        let (body, next) = body?;
        let detail = if let Some(id) = next {
            let reply = self.inner.second(Query { id, flag }, label).await;
            let _ = (stamp, id);
            match reply.0 {
                Some(detail) => Some(detail),
                missing => {
                    drop(missing);
                    None
                }
            }
        } else {
            None
        };
        Some(Combined::new(body, detail))
    }
}

// Two pollers keep `combined` a separate function, as it is in the node.
macro_rules! pollers {
    ($($poller:ident $word:literal;)*) => { impl Outer { $(
        #[inline(never)]
        fn $poller<'a>(&'a self, id: u64, flag: bool, label: &'a str) -> BoxFuture<'a, u64> {
            Box::pin(async move {
                respond(self.combined(id, flag, label).await) + $word
            })
        }
    )* } };
}
pollers! { poll_a 0; poll_b 1; }

pub fn run() {
    let outer = black_box(Outer { inner: Handler { state: Box::new(State { words: [0; 41] }) } });
    drop(black_box(outer.poll_a(black_box(1), black_box(true), black_box("a"))));
    drop(black_box(outer.poll_b(black_box(1), black_box(true), black_box("b"))));
}

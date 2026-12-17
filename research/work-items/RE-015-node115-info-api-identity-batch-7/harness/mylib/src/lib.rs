#![forbid(unsafe_code)]
//! User role: reuse a busy cache entry for two minutes, otherwise refresh it.
use chrono::TimeDelta;
use myinner::{hour, now, saturating_add, Address, BoxFuture, Cached, Caches, Handler, Lock, Role};
use std::hint::black_box;
use std::sync::Arc;

async fn user_role(this: &Handler, user: Address, label: &str) -> Role {
    let now = now();
    let cached = this.caches.roles.read("user_role_cache_peek", |cache| cache.get(&user).copied());
    let kept = 'count: {
        if let Some(Cached { role, time, count }) = cached {
            if saturating_add(&time, TimeDelta::seconds(120)) > now && count > 60 {
                return role;
            }
            if now.date() == time.date() && hour(&now) == hour(&time) {
                break 'count count;
            }
        }
        0
    };
    let count = kept;
    let role = this.user_role(user, label).await;
    this.caches.roles.write("user_role_cache_update", |cache| {
        cache.insert(user, Cached { role, time: now, count: count.saturating_add(1) })
    });
    role
}

// Two pollers keep the body a separate function, as it is in the node.
macro_rules! pollers {
    ($($poller:ident $word:literal;)*) => { $(
        #[inline(never)]
        fn $poller<'a>(this: &'a Handler, label: &'a str, user: Address) -> BoxFuture<'a, (Role, usize)> {
            Box::pin(async move { (user_role(this, user, label).await, $word) })
        }
    )* };
}
pollers! { poll_a 0; poll_b 1; }

pub fn run() {
    let handler = black_box(Handler { state: Arc::new(Lock::new(0)), caches: Arc::new(Caches::new()) });
    drop(black_box(poll_a(&handler, black_box("a"), black_box([1; 20]))));
    drop(black_box(poll_b(&handler, black_box("b"), black_box([1; 20]))));
}

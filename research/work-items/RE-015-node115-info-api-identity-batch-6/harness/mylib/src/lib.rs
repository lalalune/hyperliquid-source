#![forbid(unsafe_code)]
//! Small-vault summaries: refresh the cache when the vault count changed, then read it.
use myinner::{now_millis, Address, BoxFuture, Caches, Handler, Lock, Scope, Summary};
use std::hint::black_box;
use std::sync::Arc;

macro_rules! direct {
    ($name:ident $method:ident -> $reply:ty) => {
        async fn $name(this: &Handler) -> $reply {
            let _scope = Scope;
            this.$method(stringify!($name)).await
        }
    };
}
direct! { compute_small_vault_summaries compute_summaries -> Vec<Summary> }

async fn small_vault_summaries(this: &Handler, leader: Option<Address>) -> Vec<Summary> {
    let num_vaults = this.num_vaults("num_vaults").await;
    if this.caches.small_vaults.read("small_vault_summaries_get_len", |cache| cache.len() as u64) != num_vaults {
        let fresh = compute_small_vault_summaries(this).await;
        this.caches.small_vaults.write("small_vault_summaries_update", |cache| *cache = fresh);
    }
    let cutoff = now_millis().saturating_sub(7_200_000);
    this.caches.small_vaults.read("small_vault_summaries_get", |cache| {
        cache
            .iter()
            .filter(|row| match &leader {
                Some(leader) => row.leader == *leader,
                None => row.created >= cutoff,
            })
            .cloned()
            .collect()
    })
}

// Two pollers keep the body a separate function, as it is in the node.
macro_rules! pollers {
    ($($poller:ident $word:literal;)*) => { $(
        #[inline(never)]
        fn $poller<'a>(this: &'a Handler, leader: Option<Address>) -> BoxFuture<'a, usize> {
            Box::pin(async move { small_vault_summaries(this, leader).await.len() + $word })
        }
    )* };
}
pollers! { poll_a 0; poll_b 1; }

pub fn run() {
    let handler = black_box(Handler {
        state: Arc::new(Lock::new(0)),
        caches: Arc::new(Caches { roles: Lock::new([0; 8]), small_vaults: Lock::new(Vec::new()) }),
    });
    drop(black_box(poll_a(&handler, black_box(None))));
    drop(black_box(poll_b(&handler, black_box(None))));
}

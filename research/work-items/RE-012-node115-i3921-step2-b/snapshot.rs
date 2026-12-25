// MIT. RE-012 #3921. Included in the Wave 2 library in place of S64Drop.
// Field set from src/hl-node/src/info_request.rs, grouping from batch 11.
#[derive(Default)]
pub enum FileQuery {
    #[default]
    ReferrerStates,
    L4Snapshots {
        include_users: bool,
        include_trigger_orders: bool,
        coin: Option<String>,
        include_l4_details: bool,
    },
}

#[derive(Default)]
pub struct Snapshot {
    pub request: FileQuery,
    pub out_path: String,
    pub include_height: bool,
}

// Wave 2 uses a zero-sized result with Drop. Keep () as a compiler control.
#[cfg(not(plain))]
type Reply = RUnit;
#[cfg(plain)]
type Reply = ();

type Task<'a> = Pin<Box<dyn Future<Output = Reply> + Send + 'a>>;

impl AbciStateInfoHandler {
    fn snapshot_query<'a>(&'a self, arg: Snapshot, ctx: &'a str) -> Task<'a> {
        Box::pin(async move {
            let this = self;
            let arg = arg;
            let inner = &this.inner;
            let meta = &inner.meta;
            let local = LocalMeta::Ctx(ctx);
            with_abci_state(
                &inner.lock,
                OpArg::<Snapshot, Reply, 53> {
                    meta,
                    local: &local,
                    arg,
                    _p: core::marker::PhantomData,
                },
                false,
            )
        })
    }

    #[inline(never)]
    fn file_snapshot<'a>(&'a self, arg: Snapshot, ctx: &'a str) -> Task<'a> {
        Box::pin(async move {
            // Keep the early return shape of the async-trait expansion.
            if let Some(r) = None::<Reply> {
                return r;
            }
            let result: Reply = self.snapshot_query(arg, ctx).await;
            result
        })
    }

    // Keep a local consumer so LLVM can propagate the vtable to the caller.
    #[inline(never)]
    pub fn cancel(&self, arg: Snapshot, ctx: &str) {
        drop(std::hint::black_box(self.file_snapshot(arg, ctx)));
    }

    #[cfg(fixture)]
    pub fn fixture<'a>(&'a self, arg: Snapshot, inner: bool) -> Task<'a> {
        if inner {
            self.snapshot_query(arg, "fixture")
        } else {
            self.file_snapshot(arg, "fixture")
        }
    }
}

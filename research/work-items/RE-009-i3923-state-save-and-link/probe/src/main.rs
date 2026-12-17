#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use base_crate::{
    NaiveDateTime, current_wall_time, ensure_dir_exists, link_file, log_formatted,
    periodic_fln_and_dir,
};
use std::fmt;
use std::hint::black_box;
use std::marker::PhantomData;
use std::sync::LazyLock;

#[allow(dead_code)]
#[path = "../../../../../src/node115-abci/src/state/save_link.rs"]
mod save_link;

use save_link::{ABCI_LINK_STATE_TAG, SaveLinkInner, SaveLinkResult};

#[derive(Clone, Copy)]
struct NodeLabel<T = ()>(&'static str, PhantomData<T>);
impl<T> fmt::Display for NodeLabel<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        black_box(self);
        if black_box(false) {
            panic!("nl");
        }
        f.write_str(self.0)
    }
}

static LAZY_LABEL: LazyLock<NodeLabel<()>> = LazyLock::new(|| {
    if black_box(false) {
        panic!("lbl");
    }
    black_box(NodeLabel("node", PhantomData))
});

#[allow(dead_code)]
struct FormattedTime<T = ()> {
    date: u32,
    time: Option<(u32, u32)>,
    cached: Option<(String, u64)>,
    fmt: &'static str,
    a: u64,
    b: u64,
    _p: PhantomData<T>,
}

impl<T> fmt::Display for FormattedTime<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        black_box(self);
        if black_box(false) {
            panic!("ft");
        }
        f.write_str("t")
    }
}

#[inline(always)]
fn format_now() -> FormattedTime<()> {
    let now: NaiveDateTime = current_wall_time();
    FormattedTime {
        date: now.a,
        time: Some((now.b, now.c)),
        cached: None,
        fmt: "%Y-%m-%dT%H:%M:%S%.3fZ",
        a: 8,
        b: 0,
        _p: PhantomData,
    }
}

pub struct AbciState {
    pub pad: [u64; 5],
    pub height: u64,
}

#[inline(never)]
pub fn resolve_abci_tag(tag: &&str) -> String {
    black_box(tag);
    if black_box(false) {
        panic!("tag");
    }
    String::new()
}

#[inline(never)]
pub fn run_save_closure(env: (&&AbciState, &mut u64, &String), flag: u32) -> SaveLinkResult {
    black_box((env, flag));
    if black_box(false) {
        panic!("rsc");
    }
    SaveLinkResult {
        primary: String::new(),
        inner: SaveLinkInner {
            secondary: String::new(),
            meta: 0,
        },
    }
}

#[inline(never)]
pub fn save_and_link_state(state: &&AbciState, desc: &str) -> SaveLinkResult {
    let height = (*state).height;
    let (periodic_fln, periodic_dir) = periodic_fln_and_dir(height);
    let fln = resolve_abci_tag(&ABCI_LINK_STATE_TAG);
    let SaveLinkResult { primary, inner } = {
        let mut slot = 0u64;
        run_save_closure((state, &mut slot, &periodic_fln), 1)
    };
    ensure_dir_exists(&periodic_dir).unwrap();
    let _ = link_file(&periodic_fln, &fln);
    {
        let ft = format_now();
        let label: NodeLabel<()> = *LAZY_LABEL;
        let msg: &str = "linked abci state__________________";
        log_formatted(format_args!(
            "{} WARN >>> {} @@ {} @@ [desc: {:?}] @ [periodic_fln: {:?}] @ [fln: {:?}] @ [height: {:?}]\n\n",
            ft, label, msg, &desc, &periodic_fln, &fln, &height
        ));
    }
    SaveLinkResult { primary, inner }
}

fn main() {
    black_box((
        save_and_link_state as fn(&&AbciState, &str) -> SaveLinkResult,
        resolve_abci_tag as fn(&&str) -> String,
        run_save_closure as fn((&&AbciState, &mut u64, &String), u32) -> SaveLinkResult,
    ));
}

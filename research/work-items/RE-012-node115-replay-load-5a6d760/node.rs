//! Clean-room model of node #115 0x5a6d760 (node/src/node.rs:1012:9 read, 1013:14 unwrap):
//! load the replay_deploy_cold_quorum JSON for height n and wrap it in an Arc. MIT.
//!
//! Only load_replay_cold_quorum is compared. Every type and callee here is a stand-in whose layout follows
//! the #115 bytes (see the packet README): read_json_opt for the generic track_caller loader 0x50db0f0,
//! make_parts for 0x5647da0, ColdQuorum for the 0x50-byte config (two Vec of 0x48-byte items, dropped by
//! 0x5a4fc10), Kind for the niche enum decoded by drop glue 0x5a50710 (Replay = 0x8000000000000001). tail.0
//! stands for the 8 bytes at data+0x90 that #115 never writes on this path (unknown field). other_reader,
//! and other_parts only give the stand-ins extra callers.
use std::sync::Arc;

pub struct ColdQuorum {
    pub l1: Vec<E48>,
    pub l2: Vec<E48>,
    pub w: [u64; 4],
}

pub struct E48 {
    pub w: [u64; 9],
}

pub struct Ctx {
    pub pad: [u64; 4],
}

pub struct Parts {
    pub a: String,
    pub b: Handle,
    pub c: [u64; 4],
}

pub struct Handle {
    pub buf: Vec<u8>,
    pub id: u64,
}

pub struct Inner {
    pub a: String,
    pub kind: Kind,
}

pub enum Kind {
    Replay {
        cfg: ColdQuorum,
        c: [u64; 4],
        tail: (std::mem::MaybeUninit<u64>, u64),
    },
    Live(LivePayload),
    Big(Box<[u64; 0x306]>),
}

#[repr(C)]
pub struct LivePayload {
    pub s: Option<String>,
    pub d: Box<dyn std::any::Any + Send + Sync>,
    pub d2: Box<dyn std::any::Any + Send + Sync>,
    pub d3: Box<dyn std::any::Any + Send + Sync>,
    pub rest: [u64; 8],
}

#[track_caller]
#[inline(never)]
fn read_json_opt<T: Default>(path: &str) -> anyhow::Result<Option<T>> {
    let loc = std::panic::Location::caller();
    if std::hint::black_box(path).len() == 3 {
        anyhow::bail!("bad {}", loc);
    }
    if std::hint::black_box(path).len() == 4 {
        return Ok(None);
    }
    Ok(Some(std::hint::black_box(T::default())))
}

impl Default for ColdQuorum {
    fn default() -> Self {
        ColdQuorum {
            l1: Vec::new(),
            l2: Vec::new(),
            w: [0; 4],
        }
    }
}

#[inline(never)]
fn make_parts(ctx: &Ctx, cfg: &ColdQuorum, flag: &bool, name: &'static str) -> Parts {
    if std::hint::black_box((ctx, cfg, flag, name)).3.len() == 1 {
        panic!("x");
    }
    Parts {
        a: String::new(),
        b: Handle {
            buf: Vec::new(),
            id: 5,
        },
        c: [6; 4],
    }
}

pub fn load_replay_cold_quorum(flag: bool, n: u64, ctx: &Ctx) -> Option<(Handle, Arc<Owned>)> {
    let cfg: Option<ColdQuorum> = read_json_opt(&format!(
        "{}/hyperliquid_data/replay_deploy_cold_quorum/{}.json",
        global_constants::STATIC_CONFIG.cham_dir,
        n
    ))
    .unwrap();
    let cfg = cfg?;
    let Parts { a, b, c } = make_parts(ctx, &cfg, &flag, "initial_nv_stream_greeting_src");
    let inner = Inner {
        a,
        kind: Kind::Replay {
            tail: (std::mem::MaybeUninit::uninit(), n),
            cfg,
            c,
        },
    };
    Some((b, Arc::new(Owned(std::mem::ManuallyDrop::new(Some(inner))))))
}

pub fn other_reader(p: &str) -> Option<ColdQuorum> {
    read_json_opt::<ColdQuorum>(p).ok().flatten()
}

pub fn other_parts(ctx: &Ctx, cfg: &ColdQuorum) -> u64 {
    make_parts(ctx, cfg, &false, "other_stream_src").b.id
}

// Model the observed out-of-line cleanup at 0x5a50710 on the payload address.
// Taking the option releases it exactly once. The wrapper only models this call
// boundary. The target destructor is separately compared in #3927 wave 7.
#[repr(transparent)]
pub struct Owned(std::mem::ManuallyDrop<Option<Inner>>);
impl Drop for Owned {
    #[inline(never)]
    fn drop(&mut self) {
        drop(self.0.take());
    }
}

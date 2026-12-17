#![forbid(unsafe_code)]
use base_crate::{
    NaiveDateTime, atomic_write, current_wall_time, ensure_parent_dir, log_formatted,
};
use std::fmt;
use std::hint::black_box;
use std::marker::PhantomData;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Instant;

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

pub struct StateRef<'a>(pub &'a AbciState);

pub struct SaveClosureEnv<'a> {
    pub state: &'a &'a AbciState,
    pub path: &'a str,
}

#[repr(C)]
pub struct RmpSer<'a> {
    pub wr: &'a mut Vec<u8>,
    pub cfg: u32,
    pub flag: bool,
}

#[repr(C)]
pub struct JsonPrettySer<'a> {
    pub wr: &'a mut Vec<u8>,
    pub indent: &'static str,
    pub current_indent: usize,
    pub has_value: bool,
}

#[allow(dead_code)]
pub enum RmpErr {
    Syntax(String),
    InvalidValueWrite(std::io::Error),
    InvalidDataWrite(std::io::Error),
    UnknownLength,
    DepthLimitExceeded,
}

pub struct JsonErr(pub Box<u64>);

#[inline(never)]
fn rmp_serialize(state: &StateRef<'_>, ser: &mut RmpSer<'_>) -> Result<(), RmpErr> {
    black_box((state, ser));
    if black_box(false) {
        panic!("rmp");
    }
    if black_box(false) {
        return Err(RmpErr::Syntax(String::new()));
    }
    if black_box(false) {
        return Err(RmpErr::UnknownLength);
    }
    Ok(())
}

#[inline(never)]
fn json_serialize(state: &StateRef<'_>, ser: &mut JsonPrettySer<'_>) -> Result<(), JsonErr> {
    black_box((state, ser));
    if black_box(false) {
        panic!("json");
    }
    if black_box(false) {
        return Err(JsonErr(Box::new(1)));
    }
    Ok(())
}

#[inline(never)]
fn wrap_rmp_err(path: &&str, err: RmpErr) -> anyhow::Error {
    black_box((path, &err));
    if black_box(false) {
        panic!("wrmp");
    }
    anyhow::anyhow!("rmp")
}

#[inline(never)]
fn wrap_json_err(path: &&str, err: JsonErr) -> anyhow::Error {
    black_box((path, &err));
    if black_box(false) {
        panic!("wjson");
    }
    anyhow::anyhow!("json")
}

#[inline(never)]
fn eq_ignore_ascii_case_bytes(a: &[u8], b: &[u8]) -> bool {
    black_box((a, b));
    a.eq_ignore_ascii_case(b)
}

#[inline(always)]
fn rmp_to_vec_named(state: &StateRef<'_>) -> Result<Vec<u8>, RmpErr> {
    let mut buf = Vec::new();
    let mut ser = RmpSer {
        wr: &mut buf,
        cfg: 0x100_0400,
        flag: false,
    };
    rmp_serialize(state, &mut ser)?;
    Ok(buf)
}

#[inline(always)]
fn json_to_vec_pretty(state: &StateRef<'_>) -> Result<Vec<u8>, JsonErr> {
    let mut buf = Vec::with_capacity(0x80);
    let mut ser = JsonPrettySer {
        wr: &mut buf,
        indent: "  ",
        current_indent: 0,
        has_value: false,
    };
    json_serialize(state, &mut ser)?;
    Ok(buf)
}

#[inline(always)]
fn ctx_rmp(res: Result<Vec<u8>, RmpErr>, path: &&str) -> anyhow::Result<Vec<u8>> {
    match res {
        Ok(v) => Ok(v),
        Err(e) => Err(wrap_rmp_err(path, e)),
    }
}

#[inline(always)]
fn ctx_json(res: Result<Vec<u8>, JsonErr>, path: &&str) -> anyhow::Result<Vec<u8>> {
    match res {
        Ok(v) => Ok(v),
        Err(e) => Err(wrap_json_err(path, e)),
    }
}

#[inline(always)]
fn serialize_abci_state_inlined(state: &StateRef<'_>, path: &str) -> anyhow::Result<()> {
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes: Vec<u8> = if Path::new(path)
        .extension()
        .is_some_and(|e| eq_ignore_ascii_case_bytes(e.as_encoded_bytes(), b"rmp"))
    {
        ctx_rmp(rmp_to_vec_named(state), &path)?
    } else {
        ctx_json(json_to_vec_pretty(state), &path)?
    };
    ensure_parent_dir(path)?;
    atomic_write(&bytes, path)
}

#[inline(never)]
fn state_serialize_dev_null_live(env: SaveClosureEnv<'_>) {
    let SaveClosureEnv {
        state: state_ref,
        path,
    } = env;
    let start = Instant::now();
    let state = *state_ref;
    let height = state.height;
    let r = StateRef(state);
    serialize_abci_state_inlined(&r, path).unwrap();
    let elapsed = start.elapsed().as_secs_f64();
    let elapsed = if elapsed.is_finite() { elapsed } else { 0.0 };
    {
        let ft = format_now();
        let label: NodeLabel<()> = *LAZY_LABEL;
        let msg: &str = "serialized abci state______________________";
        log_formatted(format_args!(
            "{} WARN >>> {} @@ {} @@ [height: {:?}] @ [elapsed: {:?}]\n\n",
            ft, label, msg, &height, &elapsed
        ));
    }
}

// Semantic negative control: inline `.map_err(...)` closure extends `RmpErr` stack lifetime,
// preventing stack-slot sharing with `Result<(), RmpErr>` (`sub rsp, 0x108` instead of `0xf8`).
#[inline(always)]
fn serialize_abci_state_map_err_inline(state: &StateRef<'_>, path: &str) -> anyhow::Result<()> {
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes: Vec<u8> = if Path::new(path)
        .extension()
        .is_some_and(|e| eq_ignore_ascii_case_bytes(e.as_encoded_bytes(), b"rmp"))
    {
        rmp_to_vec_named(state).map_err(|e| wrap_rmp_err(&path, e))?
    } else {
        json_to_vec_pretty(state).map_err(|e| wrap_json_err(&path, e))?
    };
    ensure_parent_dir(path)?;
    atomic_write(&bytes, path)
}

#[inline(never)]
fn state_serialize_dev_null_map_err_inline(env: SaveClosureEnv<'_>) {
    let SaveClosureEnv {
        state: state_ref,
        path,
    } = env;
    let start = Instant::now();
    let state = *state_ref;
    let height = state.height;
    let r = StateRef(state);
    serialize_abci_state_map_err_inline(&r, path).unwrap();
    let elapsed = start.elapsed().as_secs_f64();
    let elapsed = if elapsed.is_finite() { elapsed } else { 0.0 };
    {
        let ft = format_now();
        let label: NodeLabel<()> = *LAZY_LABEL;
        let msg: &str = "serialized abci state______________________";
        log_formatted(format_args!(
            "{} WARN >>> {} @@ {} @@ [height: {:?}] @ [elapsed: {:?}]\n\n",
            ft, label, msg, &height, &elapsed
        ));
    }
}

#[inline(never)]
pub fn run_all(st: &AbciState, p1: &str, p2: &str) {
    let _ = black_box(eq_ignore_ascii_case_bytes(black_box(b"a"), black_box(b"b")));
    let st_ref: &AbciState = black_box(st);
    state_serialize_dev_null_live(SaveClosureEnv {
        state: &st_ref,
        path: p1,
    });
    state_serialize_dev_null_live(SaveClosureEnv {
        state: &st_ref,
        path: p2,
    });
    state_serialize_dev_null_map_err_inline(SaveClosureEnv {
        state: &st_ref,
        path: p1,
    });
    state_serialize_dev_null_map_err_inline(SaveClosureEnv {
        state: &st_ref,
        path: p2,
    });
}

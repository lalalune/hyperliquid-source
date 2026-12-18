#![forbid(unsafe_code)]
//! MIT. HyperEvm field dispatch. The sink records calls at the leaf-codec boundary.
use std::io;

#[derive(Debug)]
pub enum WriteError {
    Marker(io::Error),
    Data(io::Error),
}
#[derive(Debug)]
pub enum Error {
    Write(WriteError),
    Length,
    Model(&'static str),
    Depth,
    Syntax(String),
}
impl From<WriteError> for Error {
    fn from(x: WriteError) -> Self {
        Self::Write(x)
    }
}
pub enum Marker {
    Map(u8),
    Array(u8),
}
type Status = Result<(), Error>;

#[derive(Default)]
struct Trace {
    events: Vec<String>,
    fail_at: Option<usize>,
}
#[repr(C)]
pub struct Writer<'a> {
    bytes: &'a mut Vec<u8>,
    depth: u16,
    human: bool,
    named: bool,
    out: &'a mut Trace,
}
impl Writer<'_> {
    fn emit(&mut self, event: String) -> Result<(), WriteError> {
        // Keep writes through the external serializer opaque to the dispatcher.
        std::hint::black_box(&mut *self);
        if self.out.fail_at == Some(self.out.events.len()) {
            return Err(std::hint::black_box(WriteError::Data(
                io::ErrorKind::WriteZero.into(),
            )));
        }
        self.out.events.push(event);
        Ok(())
    }
}
#[inline(never)]
fn map(s: &mut Writer, n: u32) -> Result<Marker, WriteError> {
    s.emit(format!("map:{n}"))?;
    Ok(Marker::Map(n as u8))
}
#[inline(never)]
fn array(s: &mut Writer, n: u32) -> Result<Marker, WriteError> {
    s.emit(format!("array:{n}"))?;
    Ok(Marker::Array(n as u8))
}
#[inline(never)]
fn key(s: &mut Writer, k: &str) -> Result<(), WriteError> {
    s.emit(k.into())
}
// MIT. NoEvmDb marker and block hashes.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum Map {
    Small(VecDeque<([u64; 4], [u8; 32])>),
    Large(BTreeMap<[u64; 4], [u8; 32]>),
}
struct Entries<'a>(Inner<'a>);
enum Inner<'a> {
    Small(vec_deque::Iter<'a, ([u64; 4], [u8; 32])>),
    Large(btree_map::Iter<'a, [u64; 4], [u8; 32]>),
}
#[repr(C)]
struct State {
    hashes: Map,
}
#[inline(never)]
fn collect(s: &mut Writer, it: Entries) -> Status {
    let n = match it.0 {
        Inner::Small(d) => d.len(),
        Inner::Large(t) => t.len(),
    };
    s.emit(format!("collect:{n}"))?;
    Ok(())
}
#[inline(always)]
fn header(s: &mut Writer, n: u32) -> Status {
    if s.named {
        map(s, n)?;
    } else {
        array(s, n)?;
    }
    Ok(())
}
#[inline(never)]
fn variant(s: &mut Writer, _name: &str, _index: u32, tag: &str, len: usize) -> Status {
    std::hint::black_box((_name, _index));
    map(s, 1)?;
    key(s, tag)?;
    header(s, len as u32)
}
#[inline(always)]
fn state(v: &Hyper, s: &mut Writer) -> Status {
    header(s, 2)?;
    db(s)?;
    hashes(v, s)?;
    Ok(())
}

#[inline(always)]
fn hashes(v: &Hyper, s: &mut Writer) -> Status {
    if u8::from(s.named) == 1 {
        key(s, "block_hashes")?;
    }
    collect(
        s,
        Entries(match &v.state.hashes {
            Map::Small(d) => Inner::Small(d.iter()),
            Map::Large(t) => Inner::Large(t.iter()),
        }),
    )
}
#[inline(always)]
fn db(s: &mut Writer) -> Status {
    if u8::from(s.named) == 1 {
        key(s, "evm_db")?;
    }
    variant(s, "EvmDbSerde", 0, "NoEvmDb", 0)?;
    Ok(())
}

// The word arrays retain the observed offsets. Leaf contents are opaque.
#[repr(C)]
struct Hyper {
    latest: [u64; 111],
    mrb: Option<u64>,
    small: [u64; 118],
    big: [u64; 118],
    native: [u64; 3],
    erc: [u64; 3],
    ft: [u64; 4],
    state: State,
    put: [u64; 4],
    disabled: [u64; 3],
    ub: [u64; 4],
    initialized: bool,
    enabled: bool,
    ul: bool,
    dt: bool,
}
#[inline(never)]
fn latest(p: &[u64; 111], s: &mut Writer) -> Status {
    s.emit(format!("latest:{}", p[0]))?;
    Ok(())
}
#[inline(never)]
fn boolean(s: &mut Writer, b: bool) -> Status {
    s.emit(format!("bool:{b}"))?;
    Ok(())
}
#[inline(never)]
fn context(s: &mut Writer, k: &str, v: &[u64; 118]) -> Status {
    if s.named {
        key(s, k)?;
    }
    s.emit(format!("context:{}", v[0]))?;
    Ok(())
}
#[inline(never)]
fn flag(s: &mut Writer, k: &str, v: bool) -> Status {
    if s.named {
        key(s, k)?;
    }
    boolean(s, v)
}
#[inline(never)]
fn number(s: &mut Writer, k: &str, v: &[u64; 4]) -> Status {
    if s.named {
        key(s, k)?;
    }
    s.emit(format!("number:{}", v[0]))?;
    Ok(())
}
macro_rules! field {
    ($f:ident,$ty:ty,$k:literal) => {
        #[inline(never)]
        fn $f(s: &mut Writer, v: $ty) -> Status {
            if s.named {
                key(s, $k)?;
            }
            s.emit(format!("{}:{v:?}", $k))?;
            Ok(())
        }
    };
}
field!(native, &[u64; 3], "l1_to_evm_native_token_queue");
field!(erc, &[u64; 3], "l1_to_evm_erc20_queue");
field!(disabled, &[u64; 3], "disabled_core_writer_actions");
field!(put, &[u64; 4], "put");
field!(ft, &[u64; 4], "ft");
field!(mrb, Option<u64>, "mrb");
#[inline(always)]
fn blockfield(v: &Hyper, s: &mut Writer) -> Status {
    if u8::from(s.named) == 1 {
        key(s, "latest_block2")?;
    }
    latest(&v.latest, s)
}
#[inline(always)]
fn initfield(b: bool, s: &mut Writer) -> Status {
    if u8::from(s.named) == 1 {
        key(s, "is_initialized")?;
    }
    boolean(s, b)
}
#[inline(never)]
fn hyper(v: &Hyper, s: &mut Writer) -> Status {
    header(s, 15)?;
    statefield(v, s)?;
    blockfield(v, s)?;
    context(s, "small_block_context", &v.small)?;
    context(s, "big_block_context", &v.big)?;
    initfield(v.initialized, s)?;
    native(s, &v.native)?;
    erc(s, &v.erc)?;
    flag(s, "l1_transfers_enabled", v.enabled)?;
    disabled(s, &v.disabled)?;
    put(s, &v.put)?;
    flag(s, "ul", v.ul)?;
    number(s, "ub", &v.ub)?;
    ft(s, &v.ft)?;
    mrb(s, v.mrb)?;
    flag(s, "dt", v.dt)?;
    Ok(())
}
fn main() {
    std::hint::black_box(hyper as fn(&Hyper, &mut Writer) -> Status);
    std::hint::black_box(variant as fn(&mut Writer, &str, u32, &str, usize) -> Status);
    std::hint::black_box(array as fn(&mut Writer, u32) -> Result<Marker, WriteError>);
    std::hint::black_box(number as fn(&mut Writer, &str, &[u64; 4]) -> Status);
}

#[inline(always)]
fn statefield(v: &Hyper, s: &mut Writer) -> Status {
    if s.named {
        key(s, "state2")?;
    }
    state(v, s)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Hyper {
        Hyper {
            latest: [1; 111],
            mrb: Some(8),
            small: [2; 118],
            big: [3; 118],
            native: [4; 3],
            erc: [5; 3],
            ft: [6; 4],
            state: State {
                hashes: Map::Small(VecDeque::new()),
            },
            put: [7; 4],
            disabled: [8; 3],
            ub: [9; 4],
            initialized: true,
            enabled: false,
            ul: true,
            dt: false,
        }
    }
    fn run(v: &Hyper, named: bool, fail_at: Option<usize>) -> (Status, Vec<String>) {
        let mut out = Trace {
            events: vec![],
            fail_at,
        };
        let mut bytes = Vec::new();
        let result = hyper(
            v,
            &mut Writer {
                bytes: &mut bytes,
                depth: 0,
                human: false,
                named,
                out: &mut out,
            },
        );
        (result, out.events)
    }
    #[test]
    fn layout() {
        use std::mem::offset_of;
        assert_eq!(offset_of!(Writer, named), 11);
        assert_eq!(offset_of!(Hyper, mrb), 0x378);
        assert_eq!(offset_of!(Hyper, small), 0x388);
        assert_eq!(offset_of!(Hyper, big), 0x738);
        assert_eq!(offset_of!(Hyper, native), 0xae8);
        assert_eq!(offset_of!(Hyper, erc), 0xb00);
        assert_eq!(offset_of!(Hyper, ft), 0xb18);
        assert_eq!(offset_of!(Hyper, state), 0xb38);
        assert_eq!(offset_of!(Hyper, put), 0xb58);
        assert_eq!(offset_of!(Hyper, disabled), 0xb78);
        assert_eq!(offset_of!(Hyper, ub), 0xb90);
        assert_eq!(offset_of!(Hyper, initialized), 0xbb0);
        assert_eq!(offset_of!(Hyper, dt), 0xbb3);
        assert_eq!(size_of::<Entries>(), 72);
    }
    #[test]
    fn order() {
        let v = sample();
        let (res, log) = run(&v, true, None);
        res.unwrap();
        assert_eq!(
            log,
            [
                "map:15",
                "state2",
                "map:2",
                "evm_db",
                "map:1",
                "NoEvmDb",
                "map:0",
                "block_hashes",
                "collect:0",
                "latest_block2",
                "latest:1",
                "small_block_context",
                "context:2",
                "big_block_context",
                "context:3",
                "is_initialized",
                "bool:true",
                "l1_to_evm_native_token_queue",
                "l1_to_evm_native_token_queue:[4, 4, 4]",
                "l1_to_evm_erc20_queue",
                "l1_to_evm_erc20_queue:[5, 5, 5]",
                "l1_transfers_enabled",
                "bool:false",
                "disabled_core_writer_actions",
                "disabled_core_writer_actions:[8, 8, 8]",
                "put",
                "put:[7, 7, 7, 7]",
                "ul",
                "bool:true",
                "ub",
                "number:9",
                "ft",
                "ft:[6, 6, 6, 6]",
                "mrb",
                "mrb:Some(8)",
                "dt",
                "bool:false"
            ]
        );
    }
    #[test]
    fn unnamed_tree() {
        let mut v = sample();
        v.state.hashes = Map::Large(BTreeMap::from([([0; 4], [1; 32])]));
        v.mrb = None;
        let (res, log) = run(&v, false, None);
        res.unwrap();
        assert_eq!(
            log,
            [
                "array:15",
                "array:2",
                "map:1",
                "NoEvmDb",
                "array:0",
                "collect:1",
                "latest:1",
                "context:2",
                "context:3",
                "bool:true",
                "l1_to_evm_native_token_queue:[4, 4, 4]",
                "l1_to_evm_erc20_queue:[5, 5, 5]",
                "bool:false",
                "disabled_core_writer_actions:[8, 8, 8]",
                "put:[7, 7, 7, 7]",
                "bool:true",
                "number:9",
                "ft:[6, 6, 6, 6]",
                "mrb:None",
                "bool:false"
            ]
        );
    }
    #[test]
    fn early_exit() {
        let v = sample();
        for named in [false, true] {
            let (_, log) = run(&v, named, None);
            for n in 0..log.len() {
                let (res, events) = run(&v, named, Some(n));
                assert!(matches!(res, Err(Error::Write(WriteError::Data(_)))));
                assert_eq!(events, log[..n]);
            }
        }
    }
}

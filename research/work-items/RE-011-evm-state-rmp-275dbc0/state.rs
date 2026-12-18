#![forbid(unsafe_code)]
//! MIT. EvmState field dispatch. The sink records calls at the leaf-codec boundary.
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
    db: [u64; 868],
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
#[cfg_attr(outlined, inline(never))]
#[cfg_attr(not(outlined), inline(always))]
fn variant(s: &mut Writer, _name: &str, _index: u32, tag: &str, len: usize) -> Status {
    #[cfg(outlined)]
    std::hint::black_box((_name, _index));
    map(s, 1)?;
    key(s, tag)?;
    header(s, len as u32)
}
#[inline(never)]
fn state(v: &State, s: &mut Writer) -> Status {
    header(s, 2)?;
    #[cfg(outlined)]
    db(s)?;
    #[cfg(not(outlined))]
    {
        if u8::from(s.named) == 1 {
            key(s, "evm_db")?;
        }
        variant(s, "EvmDbSerde", 0, "NoEvmDb", 0)?;
    }
    hashes(v, s)?;
    Ok(())
}
fn main() {
    std::hint::black_box(state as fn(&State, &mut Writer) -> Status);
    std::hint::black_box(variant as fn(&mut Writer, &str, u32, &str, usize) -> Status);
    std::hint::black_box(array as fn(&mut Writer, u32) -> Result<Marker, WriteError>);
}

#[inline(always)]
fn hashes(v: &State, s: &mut Writer) -> Status {
    if u8::from(s.named) == 1 {
        key(s, "block_hashes")?;
    }
    collect(
        s,
        Entries(match &v.hashes {
            Map::Small(d) => Inner::Small(d.iter()),
            Map::Large(t) => Inner::Large(t.iter()),
        }),
    )
}
#[cfg(outlined)]
#[inline(always)]
fn db(s: &mut Writer) -> Status {
    if u8::from(s.named) == 1 {
        key(s, "evm_db")?;
    }
    variant(s, "EvmDbSerde", 0, "NoEvmDb", 0)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundaries() {
        assert_eq!(std::mem::offset_of!(State, hashes), 0x1b20);
        assert_eq!(std::mem::offset_of!(Writer, named), 11);
        assert_eq!(size_of::<([u64; 4], [u8; 32])>(), 64);
        assert_eq!(size_of::<Entries>(), 72);
        assert_eq!(size_of::<Status>(), 24);
    }

    #[test]
    fn fields_and_failures() {
        let small = Map::Small(VecDeque::new());
        let mut wrapped = VecDeque::with_capacity(3);
        for x in 0..3 {
            wrapped.push_back(([x; 4], [0; 32]));
        }
        wrapped.pop_front();
        wrapped.push_back(([3; 4], [0; 32]));
        assert!(!wrapped.as_slices().1.is_empty());
        let tree = BTreeMap::from([([u64::MAX; 4], [255; 32])]);
        for (hashes, n) in [
            (small, 0),
            (Map::Small(wrapped), 3),
            (Map::Large(BTreeMap::new()), 0),
            (Map::Large(tree), 1),
        ] {
            let value = State {
                db: [0; 868],
                hashes,
            };
            for named in [false, true] {
                let mut expected: Vec<String> = if named {
                    vec![
                        "map:2",
                        "evm_db",
                        "map:1",
                        "NoEvmDb",
                        "map:0",
                        "block_hashes",
                    ]
                } else {
                    vec!["array:2", "map:1", "NoEvmDb", "array:0"]
                }
                .into_iter()
                .map(String::from)
                .collect();
                expected.push(format!("collect:{n}"));
                for i in 0..=expected.len() {
                    let mut trace = Trace {
                        fail_at: Some(i),
                        ..Trace::default()
                    };
                    let mut w = Writer {
                        bytes: &mut Vec::new(),
                        depth: 0,
                        human: false,
                        named,
                        out: &mut trace,
                    };
                    let result = state(&value, &mut w);
                    assert_eq!(trace.events, expected[..i]);
                    if i == expected.len() {
                        result.unwrap()
                    } else {
                        assert!(matches!(result, Err(Error::Write(WriteError::Data(_)))));
                    }
                }
            }
        }
    }
}

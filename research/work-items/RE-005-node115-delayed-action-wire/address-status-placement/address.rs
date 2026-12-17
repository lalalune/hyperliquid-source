//! Independent MIT projection of the borrowed broadcaster variant on #115.
use action_wire::user::{BroadcasterWrite as Op, DataMode};
use std::mem::MaybeUninit as Word;
pub type Status = [Word<u64>; 3];
const BASE: u64 = 1 << 63;
#[repr(C)]
pub struct Serializer<'a> {
    pub out: &'a mut Vec<u8>,
    pub reserved: [u8; 2],
    pub human: bool,
    pub named: bool,
    pub fail: usize,
    pub kind: u64,
}
impl Serializer<'_> {
    fn emit(&mut self, op: Op) -> [u64; 2] {
        if self.out.len() == self.fail {
            return [self.kind, 0xbad11];
        }
        op.append(
            self.out,
            if self.human {
                DataMode::Hex
            } else {
                DataMode::Binary
            },
        );
        [2, 0]
    }
}
fn status([k, e]: [u64; 2]) -> Status {
    if k == 2 {
        [Word::new(BASE + 4), Word::uninit(), Word::uninit()]
    } else {
        [Word::new(BASE), Word::new(k), Word::new(e)]
    }
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn map(out: &mut std::mem::MaybeUninit<[u64; 2]>, s: &mut Serializer, n: u32) {
    assert_eq!(n, 1);
    out.write(s.emit(Op::MapOne));
}
#[unsafe(no_mangle)]
#[inline(never)]

pub fn key(s: &mut Serializer, text: &str) -> (u64, u64) {
    if s.out.len() == s.fail {
        return (s.kind, 0xbad11);
    }
    match text.len() {
        n @ 0..=31 => s.out.push(0xa0 | n as u8),
        42 => s.out.extend([0xd9, 42]),
        _ => panic!("outside broadcaster strings"),
    }
    s.out.extend(text.as_bytes());
    (2, 0)
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn address(out: &mut Serializer, name: &str, bytes: &[u8; 20]) -> Status {
    if name == "_ExtStruct" {
        let mut buf = [0; 42];
        format::render(&mut buf, bytes, false);
        let msg = "expected tuple";
        return [
            Word::new(BASE + 2),
            Word::new(msg.as_ptr() as u64),
            Word::new(msg.len() as u64),
        ];
    }
    let mut buf = [0; 42];
    let (k, e) = key(out, format::render(&mut buf, bytes, false));
    if k == 2 {
        [Word::new(BASE + 4), Word::uninit(), Word::uninit()]
    } else {
        [Word::new(BASE), Word::new(k), Word::new(e)]
    }
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn evm(id: &[u8; 32], s: &mut Serializer) -> Status {
    status(s.emit(Op::Evm(id)))
}
macro_rules! begin {
    ($s:expr, $name:expr) => {{
        let mut h = std::mem::MaybeUninit::uninit();
        map(&mut h, $s, 1);
        // SAFETY: map writes both words unconditionally before returning.
        let [k, e] = unsafe { h.assume_init() };
        if k != 2 {
            return [Word::new(BASE), Word::new(k), Word::new(e)];
        }
        let (k, e) = key($s, $name);
        if k != 2 {
            return [Word::new(BASE), Word::new(k), Word::new(e)];
        }
    }};
}
#[repr(C)]
pub struct Native {
    tag: u8,
    bytes: [u8; 32],
}
#[unsafe(no_mangle)]
pub fn variant(b: &Native, s: &mut Serializer) -> Status {
    let bytes = &b.bytes;
    if b.tag == 1 {
        begin!(s, "Broadcaster");
        address(s, "Address", bytes.first_chunk().unwrap())
    } else {
        begin!(s, "Evm");
        evm(bytes, s)
    }
}

impl From<action_wire::rmp_signable::Broadcaster> for Native {
    fn from(value: action_wire::rmp_signable::Broadcaster) -> Self {
        use action_wire::rmp_signable::Broadcaster::*;
        match value {
            Evm(bytes) => Self { tag: 0, bytes },
            Broadcaster(a) => {
                let mut bytes = [0; 32];
                bytes[..20].copy_from_slice(&a);
                Self { tag: 1, bytes }
            }
        }
    }
}

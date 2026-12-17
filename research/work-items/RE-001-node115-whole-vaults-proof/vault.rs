// MIT. Vec writer variant. Error and record layouts adapted from
// RE-001-i3925-vaults-rmp-serializers-wave1 (MIT).
#![forbid(unsafe_code)]
use std::hint::black_box;
use std::io;

#[repr(C)]
pub struct Writer {
    pub bytes: Vec<u8>,
    pub config: [u8; 3],
    pub named: bool,
}
#[derive(Debug)]
pub enum ValueWriteError {
    InvalidMarkerWrite(io::Error),
    InvalidDataWrite(io::Error),
}

#[derive(Debug)]
pub enum RmpSerdeErr {
    InvalidValueWrite(ValueWriteError),
    UnknownLength,
    DepthLimitExceeded,
    ExtraUnit,
    Syntax(String),
}

#[repr(C)]
pub struct Vault {
    pub relationship: [u8; 32],
    pub name: String,
    pub description: String,
    pub user_states: L1Map<[u8; 72], ()>,
    pub leader_commission: f64,
    pub lockup_duration: f64,
    pub create_time: [u8; 12],
    pub vault_user: [u8; 20],
    pub leader: [u8; 20],
    pub is_closed: bool,
    pub allow_deposits: bool,
    pub always_close_on_withdraw: bool,
    pub side: bool,
}

impl From<ValueWriteError> for RmpSerdeErr {
    fn from(error: ValueWriteError) -> Self {
        Self::InvalidValueWrite(error)
    }
}
type ResultSer = Result<(), RmpSerdeErr>;
#[repr(C)]
pub struct Flag(pub bool);

// Opaque call boundaries. Only the calling function is compared.
macro_rules! boundary {
    ($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty) => {
        #[inline(never)]
        fn $name($($arg: $ty),*) -> $ret {
            black_box((stringify!($name), $($arg,)*));
            black_box(Ok(()))
        }
    }
}
boundary!(string(w: &mut Writer, s: &str) -> Result<(), ValueWriteError>);
boundary!(time(w: &mut Writer, key: &str, t: &[u8;12]) -> ResultSer);
boundary!(address(a: &[u8;20], w: &mut Writer) -> ResultSer);
boundary!(commission(w: &mut Writer, n: f64) -> ResultSer);
boundary!(flag(w: &mut Writer, key: &str, b: Flag) -> ResultSer);
boundary!(duration(w: &mut Writer, n: u64) -> ResultSer);
boundary!(relation(w: &mut Writer, m: &[u8;32]) -> ResultSer);
boundary!(side(w: &mut Writer, s: bool) -> ResultSer);

impl Writer {
    #[inline]
    fn key(&mut self, k: &str) {
        if self.named {
            self.bytes.extend_from_slice(&[0xa0 | k.len() as u8]);
            self.bytes.extend_from_slice(k.as_bytes());
        }
    }
    #[inline]
    fn account(&mut self, key: &str, a: &[u8; 20]) -> ResultSer {
        if self.named {
            string(self, key)?;
        }
        address(a, self)
    }
}
pub fn serialize_vault(v: &Vault, w: &mut Writer) -> ResultSer {
    if w.named {
        w.bytes.extend_from_slice(&[0x8d])
    } else {
        w.bytes.extend_from_slice(&[0x9d])
    }
    let name = v.name.as_str();
    w.key("name");
    string(w, name)?;
    let desc = v.description.as_str();
    w.key("description");
    string(w, desc)?;
    let t = &v.create_time;
    w.key("create_time");
    time(w, "Time", t)?;
    w.account("vault_user", &v.vault_user)?;
    w.account("leader", &v.leader)?;
    states(w, &v.user_states)?;
    commission(w, v.leader_commission)?;
    flag(w, "is_closed", Flag(v.is_closed))?;
    duration(w, v.lockup_duration.to_bits())?;
    flag(w, "allow_deposits", Flag(v.allow_deposits))?;
    relation(w, &v.relationship)?;
    flag(
        w,
        "always_close_on_withdraw",
        Flag(v.always_close_on_withdraw),
    )?;
    side(w, v.side)?;
    Ok(())
}

pub fn other_time(w: &mut Writer, k: &str, t: &[u8; 12]) -> ResultSer {
    time(w, k, t)
}
pub fn reserve_other(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum L1MapIter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
pub struct IterWrap<'a, K, V>(pub L1MapIter<'a, K, V>);
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        match self {
            Self::Small(d) => L1MapIter::Small(d.iter()),
            Self::Large(m) => L1MapIter::Large(m.iter()),
        }
    }
    #[inline]
    pub fn iter_wrap(&self) -> IterWrap<'_, K, V> {
        IterWrap(self.iter())
    }
}
#[inline(never)]
fn states(w: &mut Writer, m: &L1Map<[u8; 72], ()>) -> ResultSer {
    if w.named {
        w.bytes.extend_from_slice(&[0xab]);
        w.bytes.extend_from_slice(b"user_states");
    }
    collect(w, m.iter_wrap())
}
#[inline(never)]
fn collect(w: &mut Writer, it: IterWrap<'_, [u8; 72], ()>) -> ResultSer {
    black_box((w, it));
    black_box(Ok(()))
}

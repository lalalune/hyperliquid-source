#![forbid(unsafe_code)]
//! DelayedAction rmp-serde serializers of node #115 (0x4d75be0, 0x4d75830). Layout stand-ins; MIT.
use serde::ser::{SerializeStruct, Serializer};
use serde::Serialize;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Clone, Copy)]
pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 20];
        impl_serde::serialize::serialize_raw(&mut slice, &self.0, s)
    }
}

/// Stand-in for the action enum (0xf0 bytes); its serializer is out of line in #115 (0x4d84400 / 0x4d86d80).
pub struct Action(pub [u64; 30]);
impl Serialize for Action {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = black_box(self);
        if v.0[0] == 7 {
            return Err(serde::ser::Error::custom("a"));
        }
        s.serialize_u64(v.0[1])
    }
}

#[derive(Serialize, Clone, Copy)]
pub struct Id {
    pub height: u64,
    pub tx_index: u64,
}

#[repr(C)]
pub struct DelayedAction {
    pub expires_after: Option<u64>,
    pub action: Action,
    pub id: Id,
    pub user: H160,
    pub is_frontend: bool,
    pub broadcaster: Option<H160>,
}
impl Serialize for DelayedAction {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("DelayedAction", 6)?;
        st.serialize_field("user", &self.user)?;
        st.serialize_field("action", &self.action)?;
        st.serialize_field("id", &self.id)?;
        st.serialize_field("is_frontend", &self.is_frontend)?;
        st.serialize_field("expires_after", &self.expires_after)?;
        st.serialize_field("broadcaster", &self.broadcaster)?;
        st.end()
    }
}

/// Second user of the id field, as at 0x4e0c110 / 0x4e0c590 ("data" of an adjacently tagged enum).
#[repr(C)]
pub struct Delayed {
    pub id: Id,
    pub delayed_until: u64,
}
impl Serialize for Delayed {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Delayed", 2)?;
        st.serialize_field("delayedUntil", &self.delayed_until)?;
        st.serialize_field("id", &self.id)?;
        st.end()
    }
}
#[derive(Serialize)]
#[serde(tag = "type", content = "data")]
pub enum Status {
    #[serde(rename = "delayed")]
    Delayed(Delayed),
    #[serde(rename = "done")]
    Done,
}
pub struct Statuses(pub Vec<Status>);
impl Serialize for Statuses {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().filter(|d| black_box(matches!(d, Status::Delayed(_)))))
    }
}

/// Sequence of delayed actions with an unknown length: rmp-serde buffers the elements in a
/// Serializer<Vec<u8>>, which instantiates the second serializer.
pub struct Queue(pub Vec<DelayedAction>);
impl Serialize for Queue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().filter(|d| black_box(d.is_frontend)))
    }
}

#[inline(never)]
pub fn named<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(v)
}

#[inline(never)]
pub fn compact<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(v)
}

fn main() {
    let n = std::env::args().count() as u64;
    let id = Id { height: n, tx_index: n + 1 };
    let d = DelayedAction {
        expires_after: if n > 3 { Some(n) } else { None },
        action: Action([n; 30]),
        id,
        user: H160([n as u8; 20]),
        is_frontend: n & 1 == 1,
        broadcaster: if n > 2 { Some(H160([1; 20])) } else { None },
    };
    let q = Queue(vec![d]);
    let _ = black_box(named(&q));
    let _ = black_box(compact(&q));
    let st = Statuses(vec![Status::Delayed(Delayed { id, delayed_until: n }), Status::Done]);
    let _ = black_box(named(&st));
    let _ = black_box(compact(&st));
}

use serde::ser::{Serialize, SerializeStruct, Serializer};

pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 20];
        impl_serde::serialize::serialize_raw(&mut slice, &self.0, s)
    }
}

pub struct H256(pub [u8; 32]);
impl Serialize for H256 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 32];
        impl_serde::serialize::serialize_raw(&mut slice, &self.0, s)
    }
}

pub struct Action(pub [u64; 30]);
impl Serialize for Action {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Action", 4)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?;
        st.serialize_field("d", &self.0[3])?;
        st.serialize_field("e", &self.0[4])?;
        st.serialize_field("f", &self.0[5])?;
        st.end()
    }
}

pub struct HeightTxIndex { pub height: u64, pub tx_index: u64 }
impl Serialize for HeightTxIndex {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("HeightTxIndex", 2)?;
        st.serialize_field("height", &self.height)?;
        st.serialize_field("tx_index", &self.tx_index)?;
        st.end()
    }
}

pub enum Broadcaster { Evm([u8; 32]), Broadcaster([u8; 20]) }
impl Serialize for Broadcaster {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self { Broadcaster::Evm(b) => s.serialize_u8(b[1]), Broadcaster::Broadcaster(b) => s.serialize_u8(b[2]) }
    }
}

#[repr(C)]
pub struct DelayedAction {
    pub expires_after: Option<u64>,
    pub action: Action,
    pub id: HeightTxIndex,
    pub user: H160,
    pub is_frontend: bool,
    pub broadcaster: Broadcaster,
}
impl Serialize for DelayedAction {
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

#[inline(never)]
pub fn write(v: &DelayedAction) -> String {
    let mut w: Vec<u64> = std::hint::black_box(Vec::new());
    w.reserve(std::hint::black_box(7));
    std::hint::black_box(w);
    serde_json::to_string_pretty(v).unwrap()
}

#[inline(never)]
pub fn write_all(v: &[DelayedAction]) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

pub mod other {
use super::*;
#[derive(serde::Serialize)]
pub struct Other {
    pub hash: H256,
    pub owners: Vec<H160>,
    pub is_frontend: bool,
    pub flag_a: bool,
    pub flag_b: bool,
    pub expires_after: Option<u64>,
    pub broadcaster: Broadcaster,
}

#[inline(never)]
pub fn write_other(v: &Other) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
}

pub mod extra {
    pub struct Disp(pub u64);
    impl std::fmt::Display for Disp {
        fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "d{}", self.0) }
    }
    impl serde::Serialize for Disp {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(self) }
    }
    #[inline(never)]
    pub fn write_map(m: &std::collections::BTreeMap<String, u64>) -> String { serde_json::to_string_pretty(m).unwrap() }
    #[inline(never)]
    pub fn write_map2(m: &std::collections::BTreeMap<String, Disp>) -> String { serde_json::to_string_pretty(m).unwrap() }
    #[inline(never)]
    pub fn write_disp(m: &Vec<Disp>) -> String { serde_json::to_string_pretty(m).unwrap() }
}

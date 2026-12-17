//! RE-010 probe (MIT): derived-style serde Serialize of the exchange context struct
//! (hardfork_height .. mac) into serde_json PrettyFormatter, as in node #115 0x421d730.
use serde::ser::{Serialize, SerializeStruct, Serializer};

pub struct Hardfork(pub [u64; 2]);
impl Serialize for Hardfork {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = std::hint::black_box(self);
        if v.0[0] == 255 { return Err(serde::ser::Error::custom("e")); }
        s.collect_seq(v.0.iter())
    }
}
#[derive(Clone, Copy)]
pub struct Round(pub u64);
impl Serialize for Round {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = std::hint::black_box(self.0);
        if v == 255 { return Err(serde::ser::Error::custom("e")); }
        s.serialize_u64(v)
    }
}
pub struct Tm(pub [u32; 3]);
impl Serialize for Tm {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = std::hint::black_box(self);
        if v.0[0] == 255 { return Err(serde::ser::Error::custom("e")); }
        s.collect_seq(v.0.iter())
    }
}
pub struct Nonce(pub u64);
impl Serialize for Nonce {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { nonce_u64(s, self.0) }
}
#[inline(never)]
fn nonce_u64<S: Serializer>(s: S, v: u64) -> Result<S::Ok, S::Error> { s.serialize_u64(v) }
#[inline(never)]
fn helper<S: Serializer>(s: S, v: &[u64; 4]) -> Result<S::Ok, S::Error> {
    let v = std::hint::black_box(v);
    if v[0] == 255 { return Err(serde::ser::Error::custom("e")); }
    s.collect_seq(v.iter())
}

#[repr(C)]
pub struct Ctx {
    pub tx_index: Option<u64>,
    pub hardfork_height: u64,
    pub hardfork: Hardfork,
    pub height: u64,
    pub round: Round,
    pub next_oid: u64,
    pub next_lid: u64,
    pub next_twap_id: u64,
    pub system_nonce: Nonce,
    pub mac: u64,
    pub time: Tm,
    pub prev_time: Tm,
    pub use_system_nonce: bool,
}
impl Serialize for Ctx {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Context", 13)?;
        st.serialize_field("hardfork_height", &self.hardfork_height)?;
        st.serialize_field("hardfork", &self.hardfork)?;
        st.serialize_field("height", &self.height)?;
        st.serialize_field("tx_index", &self.tx_index)?;
        st.serialize_field("round", &self.round)?;
        st.serialize_field("time", &self.time)?;
        st.serialize_field("prev_time", &self.prev_time)?;
        st.serialize_field("next_oid", &self.next_oid)?;
        st.serialize_field("next_lid", &self.next_lid)?;
        st.serialize_field("next_twap_id", &self.next_twap_id)?;
        st.serialize_field("system_nonce", &self.system_nonce)?;
        st.serialize_field("use_system_nonce", &self.use_system_nonce)?;
        st.serialize_field("mac", &self.mac)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_ctx(p: &Ctx, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}
pub struct Aux { pub a: Option<u64>, pub b: bool, pub c: Round, pub d: Tm, pub e: u64 }
impl Serialize for Aux {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Aux", 5)?;
        st.serialize_field("a", &self.a)?;
        st.serialize_field("b", &self.b)?;
        st.serialize_field("c", &self.c)?;
        st.serialize_field("d", &self.d)?;
        st.serialize_field("e", &self.e)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_aux(p: &Aux, w: &mut Vec<u8>) -> bool {
    let mut ser = serde_json::Serializer::pretty(w);
    p.serialize(&mut ser).is_ok()
}

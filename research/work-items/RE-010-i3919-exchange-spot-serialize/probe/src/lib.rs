//! RE-010 probe (MIT): derived-style serde Serialize of an exchange struct into serde_json
//! PrettyFormatter, generated from the field calls of node #115 0x3bfd020. Field types are stand-ins.
use serde::ser::{Serialize, SerializeStruct, Serializer};
#[inline(never)]
fn helper<S: Serializer>(s: S, v: &[u8]) -> Result<S::Ok, S::Error> {
    let v = std::hint::black_box(v);
    if v[0] == 255 { return Err(serde::ser::Error::custom("e")); }
    s.collect_seq(v.iter())
}
#[inline(never)]
fn byval<S: Serializer>(s: S, v: u64) -> Result<S::Ok, S::Error> { s.serialize_u64(v) }
pub struct F0(pub [u8; 864]);
impl Serialize for F0 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = std::hint::black_box(self);
        if v.0[0] == 255 { return Err(serde::ser::Error::custom("e")); }
        s.collect_seq(v.0.iter())
    }
}
pub struct T4653f00(pub [u8; 72]);
impl Serialize for T4653f00 {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(self.0[0] as u64) }
}
pub struct T46612e0(pub [u8; 32]);
impl Serialize for T46612e0 {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(self.0[0] as u64) }
}
pub struct T4667a70(pub [u8; 32]);
impl Serialize for T4667a70 {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(self.0[0] as u64) }
}
pub struct T466c1f0(pub [u8; 32]);
impl Serialize for T466c1f0 {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(self.0[0] as u64) }
}
pub struct F6(pub [u8; 16]);
impl Serialize for F6 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { helper(s, &self.0) }
}
pub struct T4667c80(pub [u8; 24]);
impl Serialize for T4667c80 {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(self.0[0] as u64) }
}
pub struct F8(pub [u8; 32]);
impl Serialize for F8 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { helper(s, &self.0) }
}
pub struct T466a550(pub [u8; 24]);
impl Serialize for T466a550 {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(self.0[0] as u64) }
}
pub struct F10(pub [u8; 8]);
impl Serialize for F10 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { helper(s, &self.0) }
}
pub struct F11(pub [u8; 32]);
impl Serialize for F11 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { helper(s, &self.0) }
}
pub struct F12(pub [u8; 32]);
impl Serialize for F12 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { helper(s, &self.0) }
}
pub struct F13(pub [u8; 280]);
impl Serialize for F13 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { helper(s, &self.0) }
}
#[repr(C)]
pub struct P {
    pub f0: F6,
    pub f10: F0,
    pub f370: T4653f00,
    pub f3b8: F13,
    pub f4d0: T46612e0,
    pub f4f0: T4667a70,
    pub f510: T466c1f0,
    pub f530: T466c1f0,
    pub f550: F8,
    pub f570: F11,
    pub f590: F12,
    pub f5b0: T466a550,
    pub f5c8: T4667c80,
    pub f5e0: F10,
}
impl Serialize for P {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("P", 14)?;
        st.serialize_field("meta", &self.f10)?;
        st.serialize_field("user_states", &self.f370)?;
        st.serialize_field("daily_exchange_scaled_and_raw_vlms", &self.f4d0)?;
        st.serialize_field("token_to_genesis", &self.f4f0)?;
        st.serialize_field("token_to_max_supply", &self.f510)?;
        st.serialize_field("token_fees_collected", &self.f530)?;
        st.serialize_field("native_token", &self.f0)?;
        st.serialize_field("spot_dusting_opted_out_users", &self.f5c8)?;
        st.serialize_field("evm_transfer_escrows", &self.f550)?;
        st.serialize_field("eec", &self.f5b0)?;
        st.serialize_field("eebl", &self.f5e0)?;
        st.serialize_field("token_to_pending_evm_contract", &self.f570)?;
        st.serialize_field("pmr", &self.f590)?;
        st.serialize_field("soh", &self.f3b8)?;
        SerializeStruct::end(std::hint::black_box(st))
    }
}
#[unsafe(no_mangle)]
pub fn zz_main(p: &P, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}
pub struct Aux { pub a0: T4653f00, pub a1: T46612e0, pub a2: T4667a70, pub a3: T466c1f0, pub a4: T4667c80, pub a5: T466a550 }
impl Serialize for Aux {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Aux", 6)?;
        st.serialize_field("a0", &self.a0)?;
        st.serialize_field("a1", &self.a1)?;
        st.serialize_field("a2", &self.a2)?;
        st.serialize_field("a3", &self.a3)?;
        st.serialize_field("a4", &self.a4)?;
        st.serialize_field("a5", &self.a5)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_aux(p: &Aux, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}

//! RE-010 probe (MIT): derived-style serde Serialize of the exchange struct serialized by node #115
//! 0x42013b0 (books, funding_tracker, twap_tracker, perp_to_annotation) into serde_json PrettyFormatter.
//! Field types are layout stand-ins; perp_to_annotation is skipped when the word at its +0x18 is zero.
//! Probe devices: the inline(never) generic helpers entry() and fin() stand in for serde_json's
//! out-of-line SerializeStruct::serialize_field / serialize_entry (0x465c840) and SerializeStruct::end
//! (0x4308380) instances of the target; the Aux structs only give those helpers more call sites.
use serde::ser::{Serialize, SerializeStruct, Serializer};
#[inline(never)]
fn helper<S: Serializer, const N: usize>(s: S, v: &[u8; N]) -> Result<S::Ok, S::Error> {
    let v = std::hint::black_box(v);
    if v[0] == 255 { return Err(serde::ser::Error::custom("e")); }
    s.collect_seq(v.iter())
}
#[inline(never)]
fn byval<S: Serializer>(s: S, v: u64) -> Result<S::Ok, S::Error> { s.serialize_u64(v) }
pub struct F0(pub [u8; 24]);
impl Serialize for F0 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { helper(s, &self.0) }
}
pub struct F1(pub [u8; 368]);
impl Serialize for F1 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = std::hint::black_box(self);
        if v.0[0] == 255 { return Err(serde::ser::Error::custom("e")); }
        s.collect_seq(v.0.iter())
    }
}
pub struct F2(pub [u8; 88]);
impl Serialize for F2 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = std::hint::black_box(self);
        if v.0[0] == 255 { return Err(serde::ser::Error::custom("e")); }
        s.collect_seq(v.0.iter())
    }
}
#[inline(never)]
fn entry<T: SerializeStruct, V: Serialize>(st: &mut T, k: &'static str, v: &V) -> Result<(), T::Error> {
    st.serialize_field(k, v)
}
#[inline(never)]
fn fin<T: SerializeStruct>(st: T) -> Result<T::Ok, T::Error> {
    st.end()
}
pub struct D(pub [u64; 3], pub u64);
impl D {
    pub fn is_empty(&self) -> bool { self.1 == 0 }
}
impl Serialize for D {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = std::hint::black_box(self);
        if v.1 == 255 { return Err(serde::ser::Error::custom("e")); }
        s.collect_seq(v.0.iter())
    }
}
#[repr(C)]
pub struct P {
    pub f0: F0,
    pub f18: F1,
    pub f188: F2,
    pub f1e0: D,
}
impl Serialize for P {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let skip = self.f1e0.is_empty();
        let mut st = s.serialize_struct("P", 3 + if skip { 0 } else { 1 })?;
        st.serialize_field("books", &self.f0)?;
        st.serialize_field("funding_tracker", &self.f18)?;
        st.serialize_field("twap_tracker", &self.f188)?;
        if !skip {
            entry(&mut st, "perp_to_annotation", &self.f1e0)?;
        } else {
            st.skip_field("perp_to_annotation")?;
        }
        fin(st)
    }
}
#[unsafe(no_mangle)]
pub fn zz_main(p: &P, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}
pub struct Aux { pub a0: D }
impl Serialize for Aux {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Aux", 1)?;
        st.serialize_field("a0", &self.a0)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_aux(p: &Aux, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}
pub struct Aux1 { pub a0: D, pub b1: u64 }
impl Serialize for Aux1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Aux1", 2)?;
        entry(&mut st, "k1", &self.a0)?;
        st.serialize_field("b", &self.b1)?;
        fin(st)
    }
}
#[unsafe(no_mangle)]
pub fn zz_aux1(p: &Aux1, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}
pub struct Aux2 { pub a0: D, pub b2: u64 }
impl Serialize for Aux2 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Aux2", 2)?;
        entry(&mut st, "k2", &self.a0)?;
        st.serialize_field("b", &self.b2)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_aux2(p: &Aux2, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}
pub struct Aux3 { pub a0: D, pub b3: u64 }
impl Serialize for Aux3 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Aux3", 2)?;
        entry(&mut st, "k3", &self.a0)?;
        st.serialize_field("b", &self.b3)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_aux3(p: &Aux3, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}
pub struct Aux4 { pub a0: D, pub b4: u64 }
impl Serialize for Aux4 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Aux4", 2)?;
        entry(&mut st, "k4", &self.a0)?;
        st.serialize_field("b", &self.b4)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_aux4(p: &Aux4, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}
pub struct Aux5 { pub a0: D, pub b5: u64 }
impl Serialize for Aux5 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Aux5", 2)?;
        entry(&mut st, "k5", &self.a0)?;
        st.serialize_field("b", &self.b5)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_aux5(p: &Aux5, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}

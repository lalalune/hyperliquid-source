//! RE-010 probe (MIT): serde_json PrettyFormatter SerializeStruct::serialize_field monomorphs with a
//! constant-propagated key, as called by the exchange struct serializers in node #115. The first eight
//! keys are the ones observed in node #115; the value types are opaque stand-ins whose serializer is an
//! out-of-line, fallible function of (serializer, &value).
use serde::ser::{Serialize, SerializeStruct, Serializer};
macro_rules! opaque {
    ($($n:ident),*) => {$(
        pub struct $n(pub [u64; 4]);
        impl Serialize for $n {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { helper(s, &self.0) }
        }
    )*};
}
#[inline(never)]
fn helper<S: Serializer>(s: S, v: &[u64; 4]) -> Result<S::Ok, S::Error> {
    let v = std::hint::black_box(v);
    if v[0] == 255 {
        return Err(serde::ser::Error::custom("e"));
    }
    s.collect_seq(v.iter())
}
opaque!(T0, T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13);
pub struct P { pub f0: T0, pub f1: T1, pub f2: T2, pub f3: T3, pub f4: T4, pub f5: T5, pub f6: T6, pub f7: T7, pub f8: T8, pub f9: T9, pub f10: T10, pub f11: T11, pub f12: T12, pub f13: T13 }
impl Serialize for P {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("P", 14)?;
        st.serialize_field("ots", &self.f0)?;
        st.serialize_field("tto", &self.f1)?;
        st.serialize_field("otq", &self.f2)?;
        st.serialize_field("qts", &self.f3)?;
        st.serialize_field("qus", &self.f4)?;
        st.serialize_field("uac", &self.f5)?;
        st.serialize_field("ust", &self.f6)?;
        st.serialize_field("user_to_pending_agent_removals", &self.f7)?;
        st.serialize_field("den", &self.f8)?;
        st.serialize_field("fs", &self.f9)?;
        st.serialize_field("mao", &self.f10)?;
        st.serialize_field("mdo", &self.f11)?;
        st.serialize_field("mnd", &self.f12)?;
        st.serialize_field("nou", &self.f13)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_ser(p: &P, w: &mut Vec<u8>) -> bool {
    let mut ser = serde_json::Serializer::pretty(w);
    p.serialize(&mut ser).is_ok()
}

pub enum E { A([u64; 7]), B([u64; 7]) }
impl Serialize for E {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = std::hint::black_box(self);
        if let E::A(x) = v {
            if x[0] == 255 {
                return Err(serde::ser::Error::custom("e"));
            }
        }
        s.collect_seq(std::hint::black_box([1u64, 2]).iter())
    }
}
pub struct Q { pub a: T0, pub o1: Option<E>, pub o2: Option<E>, pub o3: Option<E>, pub b: T1 }
impl Serialize for Q {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Q", 5)?;
        st.serialize_field("ots", &self.a)?;
        st.serialize_field("aaaaaaaaaaaaaaaaaaaaaaaaaa", &self.o1)?;
        st.serialize_field("bbbbbbbbbbbbbbbbbbbbbbb", &self.o2)?;
        st.serialize_field("cccccccccccccccccccccccccccc", &self.o3)?;
        st.serialize_field("tto", &self.b)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_q(q: &Q, w: &mut Vec<u8>) -> bool {
    let mut ser = serde_json::Serializer::pretty(w);
    q.serialize(&mut ser).is_ok()
}

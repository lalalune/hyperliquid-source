#[allow(non_snake_case)]
#[derive(PartialEq, Default)]
pub struct AbstractionCounters {
    p: Count,
    m: Count,
    l: Count,
    L: Count,
    M: LiquidationCounters,
    b: LiquidationCounters,
    c: LiquidationCounters,
    s: Stamp,
    t: Stamp,
}

use serde::{ser::SerializeStruct, Serializer};
impl Serialize for AbstractionCounters {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        let n = 0
            + if omit(&self.p) { 0 } else { 1 }
            + if omit(&self.m) { 0 } else { 1 }
            + if omit(&self.l) { 0 } else { 1 }
            + if omit(&self.L) { 0 } else { 1 }
            + if omit(&self.M) { 0 } else { 1 }
            + if omit(&self.b) { 0 } else { 1 }
            + if omit(&self.c) { 0 } else { 1 }
            + if omit(&self.s) { 0 } else { 1 }
            + if omit(&self.t) { 0 } else { 1 };
        let mut st = out.serialize_struct("AbstractionCounters", n)?;
        if !omit(&self.p) {
            st.serialize_field("p", &self.p)?;
        }
        if !omit(&self.m) {
            st.serialize_field("m", &self.m)?;
        }
        if !omit(&self.l) {
            st.serialize_field("l", &self.l)?;
        }
        if !omit(&self.L) {
            st.serialize_field("L", &self.L)?;
        }
        if !omit(&self.M) {
            nested(&mut st, "M", &self.M)?;
        }
        if !omit(&self.b) {
            nested(&mut st, "b", &self.b)?;
        }
        if !omit(&self.c) {
            nested(&mut st, "c", &self.c)?;
        }
        if !omit(&self.s) {
            st.serialize_field("s", &self.s)?;
        }
        if !omit(&self.t) {
            nested(&mut st, "t", &self.t)?;
        }
        st.end()
    }
}
#[derive(Serialize)]
pub struct Pair {
    a: Stamp,
    b: Stamp,
}
pub fn pair<W: std::io::Write>(
    x: &Pair,
    out: &mut rmp_serde::Serializer<W>,
) -> Result<(), rmp_serde::encode::Error> {
    let mut st = out.serialize_struct("Pair", 2)?;
    nested(&mut st, "a", &x.a)?;
    nested(&mut st, "b", &x.b)?;
    st.end()
}
#[inline(never)]
fn nested<S: SerializeStruct, V: Serialize>(
    s: &mut S,
    key: &'static str,
    v: &V,
) -> Result<(), S::Error> {
    s.serialize_field(key, v)
}
#[derive(serde::Serialize, PartialEq, Default)]
pub struct Value(u64);
#[inline(never)]
pub fn ctr_field<W: std::io::Write>(
    mut s: rmp_serde::encode::Compound<'_, W, rmp_serde::config::DefaultConfig>,
    ctr: &ExchangeCounters,
) -> Result<(), rmp_serde::encode::Error> {
    s.serialize_field("ctr", ctr)
}
pub fn emit<W: std::io::Write>(
    s: rmp_serde::encode::Compound<'_, W, rmp_serde::config::DefaultConfig>,
    ctr: &ExchangeCounters,
) -> Result<(), rmp_serde::encode::Error> {
    ctr_field(s, ctr)
}

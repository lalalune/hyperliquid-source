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
pub fn write<W: std::io::Write>(
    x: &AbstractionCounters,
    out: &mut rmp_serde::Serializer<W>,
) -> Result<(), rmp_serde::encode::Error> {
    let n = 0
        + if omit(&x.p) { 0 } else { 1 }
        + if omit(&x.m) { 0 } else { 1 }
        + if omit(&x.l) { 0 } else { 1 }
        + if omit(&x.L) { 0 } else { 1 }
        + if omit(&x.M) { 0 } else { 1 }
        + if omit(&x.b) { 0 } else { 1 }
        + if omit(&x.c) { 0 } else { 1 }
        + if omit(&x.s) { 0 } else { 1 }
        + if omit(&x.t) { 0 } else { 1 };
    let mut st = out.serialize_struct("AbstractionCounters", n)?;
    if !omit(&x.p) {
        st.serialize_field("p", &x.p)?;
    }
    if !omit(&x.m) {
        st.serialize_field("m", &x.m)?;
    }
    if !omit(&x.l) {
        st.serialize_field("l", &x.l)?;
    }
    if !omit(&x.L) {
        st.serialize_field("L", &x.L)?;
    }
    if !omit(&x.M) {
        st.serialize_field("M", &x.M)?;
    }
    if !omit(&x.b) {
        st.serialize_field("b", &x.b)?;
    }
    if !omit(&x.c) {
        st.serialize_field("c", &x.c)?;
    }
    if !omit(&x.s) {
        st.serialize_field("s", &x.s)?;
    }
    if !omit(&x.t) {
        nested(&mut st, "t", &x.t)?;
    }
    st.end()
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
use counter::Count;
#[inline(never)]
fn nested<S: SerializeStruct>(s: &mut S, key: &'static str, v: &Stamp) -> Result<(), S::Error> {
    s.serialize_field(key, v)
}

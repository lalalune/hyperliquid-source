use serde::ser::SerializeStruct;
use serde_json::ser::Compound;

pub mod fields {
    use super::*;
    #[inline(never)]
    pub fn number<S: SerializeStruct>(
        fields: &mut S,
        key: &'static str,
        n: &u64,
    ) -> Result<(), S::Error> {
        fields.serialize_field(key, n)
    }

    #[inline(never)]
    pub fn execution<S: SerializeStruct>(
        fields: &mut S,
        key: &'static str,
        n: &Executed,
    ) -> Result<(), S::Error> {
        fields.serialize_field(key, n)
    }

    #[inline(never)]
    pub fn notional<S: SerializeStruct>(
        fields: &mut S,
        key: &'static str,
        n: &Notional,
    ) -> Result<(), S::Error> {
        fields.serialize_field(key, n)
    }

    #[inline(never)]
    pub fn finish<S: SerializeStruct>(fields: S) -> Result<S::Ok, S::Error> {
        fields.end()
    }
}
use fields::*;
pub fn write_state<M, W: std::io::Write, F: serde_json::ser::Formatter>(
    value: &TwapState<M>,
    serializer: &mut serde_json::Serializer<W, F>,
) -> serde_json::Result<()> {
    let mut fields = serializer.serialize_struct("TwapState", 7)?;
    fields.serialize_field("u", &value.user)?;
    fields.serialize_field("s", &value.spec)?;
    number(&mut fields, "t", &value.slices)?;
    fields.serialize_field("n", &value.next)?;
    execution(&mut fields, "e", &value.executed)?;
    field_notional(&mut fields, &value.executed_ntl)?;
    field_number(&mut fields, &value.executed_sz.0)?;
    finish(fields)
}

#[inline(always)]
fn field_notional<W: std::io::Write, F: serde_json::ser::Formatter>(
    fields: &mut Compound<W, F>,
    n: &Notional,
) -> serde_json::Result<()> {
    match fields {
        Compound::Map { .. } => notional(fields, "E", n)?,
        _ => fields.serialize_field("E", n)?,
    }
    Ok(())
}

#[inline(always)]
fn field_number<W: std::io::Write, F: serde_json::ser::Formatter>(
    fields: &mut Compound<W, F>,
    n: &u64,
) -> serde_json::Result<()> {
    match fields {
        Compound::Map { .. } => number(fields, "S", n)?,
        _ => fields.serialize_field("S", n)?,
    }
    Ok(())
}


#[inline(never)]
pub fn entry<S: serde::ser::SerializeMap, T: Serialize>(
    fields: &mut S, key: &'static str, n: &T,
) -> Result<(), S::Error> {
    fields.serialize_entry(key,n)
}

#[inline(always)]
fn spec_field<W: std::io::Write, F: serde_json::ser::Formatter,T: Serialize>(
    fields: &mut Compound<W,F>, key: &'static str, n: &T,
) -> serde_json::Result<()> {
    match fields {
        Compound::Map {..} => entry(fields,key,n)?,
        _ => fields.serialize_field(key,n)?,
    }
    Ok(())
}

pub fn write_spec<M,W: std::io::Write,F: serde_json::ser::Formatter>(
    value: &TwapSpec<M>, serializer: &mut serde_json::Serializer<W,F>
) -> serde_json::Result<()> {
    let mut fields = serializer.serialize_struct("TwapSpec",
        5+(!is_default(&value.reduce_only)) as usize+(!is_default(&value.randomize)) as usize)?;
    if !is_default(&value.reduce_only) {
        fields.serialize_field("r",&value.reduce_only)?;
    }
    if !is_default(&value.randomize) {
        fields.serialize_field("R",&value.randomize)?;
    }
    fields.serialize_field("a",&value.asset)?;
    fields.serialize_field("s",&value.side)?;
    spec_field(&mut fields,"z",&value.size)?;
    spec_field(&mut fields,"d",&value.duration)?;
    spec_field(&mut fields,"sp",&value.slice_px)?;
    finish(fields)
}

use node115_context_encoder::{Context, Mode, OutsideTimestampProfile, encode};

// All three caller keys are short ASCII fixstr values.
fn key(out: &mut Vec<u8>, mode: Mode, name: &str) {
    if mode == Mode::Map {
        out.push(0xa0 | name.len() as u8);
        out.extend_from_slice(name.as_bytes());
    }
}

/// Start the checkpoint through exchange.locus.ctx, inclusive.
///
/// The returned fragment leaves 16 locus fields and 58 exchange fields
/// unwritten. It is not a standalone MessagePack document or a root preimage.
pub fn checkpoint_through_context(
    ctx: &Context,
    mode: Mode,
) -> Result<Vec<u8>, OutsideTimestampProfile> {
    let body = encode(ctx, mode)?;
    let mut out = Vec::with_capacity(body.len() + if mode == Mode::Map { 26 } else { 7 });
    let (outer, wide) = match mode {
        Mode::Map => (0x81, 0xde),
        Mode::Sequence => (0x91, 0xdc),
    };
    out.push(outer);
    for (name, fields) in [("exchange", 59u16), ("locus", 17)] {
        key(&mut out, mode, name);
        out.push(wide);
        out.extend_from_slice(&fields.to_be_bytes());
    }
    key(&mut out, mode, "ctx");
    out.extend_from_slice(&body);
    Ok(out)
}

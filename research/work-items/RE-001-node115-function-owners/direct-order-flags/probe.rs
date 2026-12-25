#[repr(C)]
pub struct Writer {
    bytes: Vec<u8>,
    options: [u8; 3],
    named: bool,
}
type Result = std::result::Result<(), rmp_serde::encode::Error>;

#[no_mangle]
pub fn encode_marker(value: rmp::Marker) -> u8 {
    value.to_u8()
}

#[inline(never)]
fn flag(w: &mut Writer, key: &'static str, value: bool) -> Result {
    if w.named {
        rmp::encode::write_str(&mut w.bytes, key)?;
    }
    w.bytes.extend_from_slice(&[(if value { rmp::Marker::True } else { rmp::Marker::False }).to_u8()]);
    Ok(())
}

#[no_mangle]
pub fn emit_flags(w: &mut Writer, flags: &[bool; 3]) -> Result {
    flag(w, "isTrigger", flags[0])?;
    flag(w, "isPositionTpsl", flags[1])?;
    flag(w, "reduceOnly", flags[2])
}

#[no_mangle]
pub fn reserve_orders(rows: &mut Vec<[u64; 21]>, extra: usize) {
    rows.reserve(extra)
}

#[no_mangle]
pub fn named_flag(w: &mut Writer, key: &'static str, value: bool) -> Result {
    flag(w, key, value)
}

#[no_mangle]
pub fn text(buf: &mut Vec<u8>, s: &str) -> Result {
    rmp::encode::write_str(buf, s)?;
    Ok(())
}

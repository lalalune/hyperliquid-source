use std::io;
use writer_context::Writer;
pub type R = Result<rmp::Marker, rmp::encode::ValueWriteError<io::Error>>;
#[inline(never)]
fn w16(w: &mut &mut Writer, n: u16) -> Result<(), rmp::encode::ValueWriteError<io::Error>> {
    rmp::encode::write_u16(w, n)
}
#[inline(never)]
fn w32(w: &mut &mut Writer, n: u32) -> Result<(), rmp::encode::ValueWriteError<io::Error>> {
    rmp::encode::write_u32(w, n)
}
#[inline(never)]
fn w64(w: &mut &mut Writer, n: u64) -> Result<(), rmp::encode::ValueWriteError<io::Error>> {
    rmp::encode::write_u64(w, n)
}
#[no_mangle]
pub fn encode_uint(w: &mut &mut Writer, n: u64) -> R {
    use rmp::Marker;
    if n < 256 {
        rmp::encode::write_uint8(w, n as u8)
    } else if n < 65536 {
        w16(w, n as u16).and(Ok(Marker::U16))
    } else if n < 4294967296 {
        w32(w, n as u32).and(Ok(Marker::U32))
    } else {
        w64(w, n).and(Ok(Marker::U64))
    }
}

// MIT. Independently authored from node #115 control/data-flow observations.
// This reconstructs the complete field writer, with the called codecs explicit.
#![forbid(unsafe_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteError(pub u64, pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error { InvalidValueWrite(WriteError), Time([u64; 3]) }
pub trait Sink {
    fn header(&mut self, map: bool, fields: u32) -> Result<(), WriteError>;
    fn key(&mut self, key: &'static str) -> Result<(), WriteError>;
    fn unsigned(&mut self, value: u64) -> Result<(), WriteError>;
    fn time(&mut self, newtype: &'static str, packed: &[u8]) -> Result<(), Error>;
}
/// Materialized value bytes, not a checkpoint decoder. Native source offsets:
/// nv +0, ne +8, optional packed Time +16 (zero date dword is None).
/// Source lifetime is immutable for the call, matching the native borrow.
pub fn serialize(value: &[u8; 32], mode: u8, out: &mut impl Sink) -> Result<(), Error> {
    let nv = u64::from_le_bytes(value[0..8].try_into().unwrap());
    let ne = u64::from_le_bytes(value[8..16].try_into().unwrap());
    let date = u32::from_le_bytes(value[16..20].try_into().unwrap());
    let count = u32::from(date != 0) + u32::from(nv != 0) + u32::from(ne != 0);
    out.header(mode != 0, count).map_err(Error::InvalidValueWrite)?;
    if date != 0 {
        if mode == 1 { out.key("ms").map_err(Error::InvalidValueWrite)?; }
        out.time("Time", &value[16..28])?;
    }
    if nv != 0 {
        if mode == 1 { out.key("nv").map_err(Error::InvalidValueWrite)?; }
        out.unsigned(nv).map_err(Error::InvalidValueWrite)?;
    }
    if ne != 0 {
        if mode == 1 { out.key("ne").map_err(Error::InvalidValueWrite)?; }
        out.unsigned(ne).map_err(Error::InvalidValueWrite)?;
    }
    Ok(())
}

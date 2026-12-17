#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    First = 0,
    Unknown(String) = 0x107,
    Disabled = 0x108,
    UnknownDex = 0x156,
    TooLong(*const String) = 0x158,
    Other([u64; 13]) = 0x1a1,
}

#[derive(Default)]
pub struct Dexes(pub Vec<(String, usize)>);
#[inline(never)]
pub fn by_name(dexes: &Dexes, name: &str) -> Result<Option<usize>, Error> {
    if name == "spot" {
        return Ok(None);
    }
    let row = if name.is_empty() {
        dexes.0.first()
    } else {
        dexes.0.iter().find(|r| r.0 == name)
    };
    row.map(|r| Some(r.1)).ok_or(Error::UnknownDex)
}

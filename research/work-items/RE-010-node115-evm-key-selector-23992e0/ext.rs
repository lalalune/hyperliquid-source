#[repr(u16)]
pub enum Error<'a> {
    First = 0,
    UnknownToken(String) = 0x107,
    Disabled = 0x108,
    UnknownDex = 0x156,
    TooLong(&'a String) = 0x158,
    Other(Vec<u64>, [u64; 10]) = 0x1a1,
}
pub struct Tokens(pub Vec<String>);
pub struct Dexes(pub Vec<String>);
#[inline(never)]
pub fn token_by_name(name: &str, t: &Tokens) -> Option<usize> { t.0.iter().position(|s| s == name) }
#[inline(never)]
pub fn dex_by_name<'a>(d: &Dexes, name: &str) -> Result<Option<usize>, Error<'a>> {
    if name == "spot" { return Ok(None); }
    d.0.iter().position(|s| s == name).map(Some).ok_or(Error::UnknownDex)
}

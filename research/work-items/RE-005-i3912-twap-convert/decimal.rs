// ABI probe. Conversion and error messages are outside the compared function.
include!("err.rs");

#[inline(never)]
pub fn scaled(s: &mut String) -> Result<u64, Error> {
    let s = std::mem::take(s);
    node115_alt_trading_action_deserialize::decode::scaled(&s).map_err(Error::Text)
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Text(text) => f.write_str(text),
            _ => f.write_str("conversion error"),
        }
    }
}

use rust_decimal::{
    prelude::{FromPrimitive, ToPrimitive},
    Decimal,
};

// Layout projection of the shared action error. Other, Text, Pair and Wide
// model out-of-line drop and size only. Only three error tags are used.
#[repr(u16)]
#[derive(Debug)]
pub enum Error<'a> {
    Other(Box<dyn std::error::Error>) = 0,
    Text(String),
    Pair(String, String),
    Conversion = 0xaf,
    Parse = 0xb0,
    TooLong(&'a String) = 0x158,
    Wide([u128; 6]) = 417,
}

#[inline(never)]
pub fn parse_decimal(text: &str) -> Result<Decimal, Error<'_>> {
    Decimal::from_str_exact(text).or_else(|_| {
        let float = text.parse::<f64>().map_err(|_| Error::Parse)?;
        Decimal::from_f64(float).ok_or(Error::Parse)
    })
}

pub fn rate(text: &String) -> Result<f64, Error<'_>> {
    parse_decimal(text)?.to_f64().ok_or(Error::Conversion)
}

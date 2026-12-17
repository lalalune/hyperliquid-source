//! Index read from text: hexadecimal after 0x, else decimal.
use serde::de::Error;

pub fn parse_index<E: Error>(s: &str) -> Result<u64, E> {
    match s.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16)
            .map_err(|e| E::custom(format!("Failed to parse hex encoded index value: {e}"))),
        None => s
            .parse()
            .map_err(|e| E::custom(format!("Failed to parse numeric index: {e}"))),
    }
}

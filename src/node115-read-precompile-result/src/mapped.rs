//! Map-form result visitor after successful key decoding (#115, 0x2692070).
use crate::ReadPrecompileResultKind;

/// Unit variants finish here. The caller must decode the fields of Ok.
#[derive(Debug, Eq, PartialEq)]
pub enum MappedValue {
    OkFields,
    Unit(ReadPrecompileResultKind),
}

#[derive(Debug, Eq, PartialEq)]
pub enum UnitError {
    MissingMarker,
    /// Marker discriminant and, only for compact forms, its inline value.
    /// Negative fixints retain their two's-complement byte.
    TypeMismatch {
        marker: u8,
        inline: Option<u8>,
    },
}

impl ReadPrecompileResultKind {
    /// Enter the value of a one-entry result map. A unit consumes exactly
    /// one marker, even on mismatch. Bare names bypass this operation.
    pub fn read_mapped_value(self, input: &mut &[u8]) -> Result<MappedValue, UnitError> {
        if self == Self::Ok {
            return Ok(MappedValue::OkFields);
        }
        let (&byte, rest) = input.split_first().ok_or(UnitError::MissingMarker)?;
        *input = rest;
        let (marker, inline) = match byte {
            0xc0 => return Ok(MappedValue::Unit(self)),
            0x00..=0x7f => (0, Some(byte)),
            0x80..=0x9f => (byte & 0xf0, Some(byte & 15)),
            0xa0..=0xbf => (0xa0, Some(byte & 31)),
            0xe0..=0xff => (0xe0, Some(byte)),
            _ => (byte, None),
        };
        Err(UnitError::TypeMismatch { marker, inline })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_unit_consumes_only_the_marker_even_on_error() {
        let mut input = &[0xbf, 0xc0][..];
        let kind = ReadPrecompileResultKind::from_bytes(b"Error").unwrap();
        assert_eq!(
            kind.read_mapped_value(&mut input),
            Err(UnitError::TypeMismatch {
                marker: 0xa0,
                inline: Some(31),
            })
        );
        assert_eq!(input, &[0xc0]);
        assert_eq!(
            kind.read_mapped_value(&mut input),
            Ok(MappedValue::Unit(kind))
        );
        assert_eq!(
            kind.read_mapped_value(&mut input),
            Err(UnitError::MissingMarker)
        );
    }
}

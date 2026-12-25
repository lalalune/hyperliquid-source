use bincode_fork::{DecodeError, IntegerType};

#[cold]
#[inline(never)]
pub fn reject(expected: IntegerType, found: IntegerType) -> Result<usize, DecodeError> {
    Err(DecodeError::InvalidIntegerType { expected, found })
}

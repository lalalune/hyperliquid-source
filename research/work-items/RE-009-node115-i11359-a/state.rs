// SPDX-License-Identifier: MIT
//! Local ABCI MessagePack sequence arm. The child decoder owns its cursor updates.
#[derive(Debug, PartialEq)]
pub enum Failure<E> {
    MissingMarker,
    OtherArm(u8),
    ShortCount,
    Empty,
    Child(E),
    Excess { consumed: u32 },
}

fn take(input: &mut &[u8]) -> Option<u8> {
    let (&byte, tail) = input.split_first()?;
    *input = tail;
    Some(byte)
}

pub fn restore_array<'a, T, E, R>(
    input: &mut &'a [u8],
    decode_exchange: impl FnOnce(&mut &'a [u8], u16) -> Result<T, E>,
    checkpoint: impl FnOnce(T) -> R,
) -> Result<R, Failure<E>> {
    use Failure::*;
    let count = match take(input).ok_or(MissingMarker)? {
        m @ 0x90..=0x9f => u32::from(m & 15),
        m @ (0xdc | 0xdd) => {
            let mut n = 0u32;
            for _ in 0..if m == 0xdc { 2 } else { 4 } {
                n = (n << 8) | u32::from(take(input).ok_or(ShortCount)?);
            }
            n
        }
        m => return Err(OtherArm(m)),
    };
    if count == 0 {
        return Err(Empty);
    }
    let state = decode_exchange(input, 31).map_err(Child)?;
    if count != 1 {
        return Err(Excess { consumed: 1 });
    }
    Ok(checkpoint(state))
}

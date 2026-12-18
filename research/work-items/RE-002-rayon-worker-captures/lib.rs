pub enum Row {
    Left(Vec<u8>),
    Right(Vec<u8>),
    Empty,
}

#[inline(never)]
pub fn select<const N: usize>(capture: [u64; N]) -> Row {
    match capture[0] {
        0 => Row::Empty,
        1 => Row::Left(capture[1].to_le_bytes().to_vec()),
        _ => Row::Right(capture[2].to_le_bytes().to_vec()),
    }
}

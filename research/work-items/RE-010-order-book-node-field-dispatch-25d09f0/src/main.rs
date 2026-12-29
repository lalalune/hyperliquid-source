#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    PrevKey,
    NextKey,
    IsPositionTpsl,
    RestingSz,
    OrigSz,
    PriorityRate,
    User,
    Tif,
    Core,
    Oid,
    Ignore,
}

// Only Parsed is observed. The opaque alternative models an indirect
// return without assigning a meaning to any bytes beyond the field.
#[repr(u8)]
pub enum FieldResult {
    Opaque([usize; 2]) = 0,
    Parsed(Field) = 9,
}

#[no_mangle]
pub fn target_fn(input: &[u8]) -> FieldResult {
    use FieldResult::Parsed;

    match input {
        b"p" => Parsed(Field::PrevKey),
        b"prev_key" => Parsed(Field::PrevKey),
        b"n" => Parsed(Field::NextKey),
        b"next_key" => Parsed(Field::NextKey),
        b"i" => Parsed(Field::IsPositionTpsl),
        b"is_position_tpsl" => Parsed(Field::IsPositionTpsl),
        b"r" => Parsed(Field::RestingSz),
        b"resting_sz" => Parsed(Field::RestingSz),
        b"O" => Parsed(Field::OrigSz),
        b"orig_sz" => Parsed(Field::OrigSz),
        b"P" => Parsed(Field::PriorityRate),
        b"priority_rate" => Parsed(Field::PriorityRate),
        b"u" => Parsed(Field::User),
        b"user" => Parsed(Field::User),
        b"t" => Parsed(Field::Tif),
        b"tif" => Parsed(Field::Tif),
        b"c" => Parsed(Field::Core),
        b"core" => Parsed(Field::Core),
        b"o" => Parsed(Field::Oid),
        b"oid" => Parsed(Field::Oid),
        _ => Parsed(Field::Ignore),
    }
}

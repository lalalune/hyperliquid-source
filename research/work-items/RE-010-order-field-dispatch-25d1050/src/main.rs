#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    Timestamp,
    Sz,
    ReduceOnly,
    Relationships,
    Description,
    Cloid,
    Id,
    Side,
    LimitPx,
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
        b"timestamp" => Parsed(Field::Timestamp),
        b"t" => Parsed(Field::Timestamp),
        b"sz" => Parsed(Field::Sz),
        b"S" => Parsed(Field::Sz),
        b"reduceOnly" => Parsed(Field::ReduceOnly),
        b"r" => Parsed(Field::ReduceOnly),
        b"relationships" => Parsed(Field::Relationships),
        b"R" => Parsed(Field::Relationships),
        b"description" => Parsed(Field::Description),
        b"d" => Parsed(Field::Description),
        b"cloid" => Parsed(Field::Cloid),
        b"c" => Parsed(Field::Cloid),
        b"i" => Parsed(Field::Id),
        b"b" => Parsed(Field::Id),
        b"side" => Parsed(Field::Side),
        b"s" => Parsed(Field::Side),
        b"limitPx" => Parsed(Field::LimitPx),
        b"l" => Parsed(Field::LimitPx),
        _ => Parsed(Field::Ignore),
    }
}

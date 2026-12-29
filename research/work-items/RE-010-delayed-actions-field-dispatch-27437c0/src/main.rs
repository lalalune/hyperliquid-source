#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    DelayedActions,
    UserToNDelayedActions,
    Ldb,
    NTotalDelayedActions,
    MaxNDelayedActions,
    DelayScale,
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
        b"delayed_actions" => Parsed(Field::DelayedActions),
        b"user_to_n_delayed_actions" => Parsed(Field::UserToNDelayedActions),
        b"ldb" => Parsed(Field::Ldb),
        b"n_total_delayed_actions" => Parsed(Field::NTotalDelayedActions),
        b"max_n_delayed_actions" => Parsed(Field::MaxNDelayedActions),
        b"delay_scale" => Parsed(Field::DelayScale),
        _ => Parsed(Field::Ignore),
    }
}

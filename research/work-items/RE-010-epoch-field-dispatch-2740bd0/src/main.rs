#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    EpochStates,
    ActiveEpoch,
    CurEpochState,
    CurEpoch,
    EpochDurationSeconds,
    AllowedValidators,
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
        b"epoch_states" => Parsed(Field::EpochStates),
        b"active_epoch" => Parsed(Field::ActiveEpoch),
        b"cur_epoch_state" => Parsed(Field::CurEpochState),
        b"cur_epoch" => Parsed(Field::CurEpoch),
        b"epoch_duration_seconds" => Parsed(Field::EpochDurationSeconds),
        b"allowed_validators" => Parsed(Field::AllowedValidators),
        _ => Parsed(Field::Ignore),
    }
}

#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    HardforkHeight,
    Hardfork,
    Height,
    TxIndex,
    Round,
    Time,
    PrevTime,
    NextOid,
    NextLid,
    NextTwapId,
    SystemNonce,
    UseSystemNonce,
    Mac,
    Ignore,
}

#[repr(u8)]
pub enum FieldResult {
    Opaque([usize; 2]) = 0,
    Parsed(Field) = 9,
}

#[no_mangle]
pub fn target_fn(input: &[u8]) -> FieldResult {
    use FieldResult::Parsed;

    match input {
        b"hardfork_height" | b"initial_height" => Parsed(Field::HardforkHeight),
        b"hardfork" => Parsed(Field::Hardfork),
        b"height" => Parsed(Field::Height),
        b"tx_index" => Parsed(Field::TxIndex),
        b"round" | b"consensus_round" => Parsed(Field::Round),
        b"time" => Parsed(Field::Time),
        b"prev_time" => Parsed(Field::PrevTime),
        b"next_oid" => Parsed(Field::NextOid),
        b"next_lid" => Parsed(Field::NextLid),
        b"next_twap_id" => Parsed(Field::NextTwapId),
        b"system_nonce" => Parsed(Field::SystemNonce),
        b"use_system_nonce" => Parsed(Field::UseSystemNonce),
        b"mac" => Parsed(Field::Mac),
        _ => Parsed(Field::Ignore),
    }
}

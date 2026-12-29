#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    Meta,
    UserStates,
    DailyExchangeScaledAndRawVlms,
    TokenToGenesis,
    TokenToMaxSupply,
    TokenFeesCollected,
    NativeToken,
    SpotDustingOptedOutUsers,
    EvmTransferEscrows,
    Eec,
    Eebl,
    TokenToPendingEvmContract,
    Pmr,
    Soh,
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
        b"meta" => Parsed(Field::Meta),
        b"user_states" => Parsed(Field::UserStates),
        b"daily_exchange_scaled_and_raw_vlms" => Parsed(Field::DailyExchangeScaledAndRawVlms),
        b"token_to_genesis" => Parsed(Field::TokenToGenesis),
        b"token_to_max_supply" => Parsed(Field::TokenToMaxSupply),
        b"token_fees_collected" => Parsed(Field::TokenFeesCollected),
        b"native_token" => Parsed(Field::NativeToken),
        b"spot_dusting_opted_out_users" => Parsed(Field::SpotDustingOptedOutUsers),
        b"evm_transfer_escrows" => Parsed(Field::EvmTransferEscrows),
        b"eec" => Parsed(Field::Eec),
        b"eebl" => Parsed(Field::Eebl),
        b"token_to_pending_evm_contract" => Parsed(Field::TokenToPendingEvmContract),
        b"pmr" => Parsed(Field::Pmr),
        b"soh" => Parsed(Field::Soh),
        _ => Parsed(Field::Ignore),
    }
}

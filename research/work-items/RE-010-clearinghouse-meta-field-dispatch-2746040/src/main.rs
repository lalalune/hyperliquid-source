#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    Meta,
    UserStates,
    Oracle,
    TotalNetDeposit,
    TotalNonBridgeDeposit,
    PerformAutoDeleveraging,
    AdlShortfallRemaining,
    Bridge2WithdrawFee,
    DailyExchangeScaledAndRawVlms,
    HaltedAssets,
    OverrideMaxSignedDistancesFromOracle,
    MaxWithdrawLeverage,
    LastSetGlobalTime,
    Lnsgt,
    UsdcNtlScale,
    IsolatedExternal,
    IsolatedOracle,
    Moh,
    Znfn,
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
        b"oracle" => Parsed(Field::Oracle),
        b"total_net_deposit" => Parsed(Field::TotalNetDeposit),
        b"total_non_bridge_deposit" => Parsed(Field::TotalNonBridgeDeposit),
        b"perform_auto_deleveraging" => Parsed(Field::PerformAutoDeleveraging),
        b"adl_shortfall_remaining" => Parsed(Field::AdlShortfallRemaining),
        b"bridge2_withdraw_fee" => Parsed(Field::Bridge2WithdrawFee),
        b"daily_exchange_scaled_and_raw_vlms" => Parsed(Field::DailyExchangeScaledAndRawVlms),
        b"halted_assets" => Parsed(Field::HaltedAssets),
        b"override_max_signed_distances_from_oracle" => Parsed(Field::OverrideMaxSignedDistancesFromOracle),
        b"max_withdraw_leverage" => Parsed(Field::MaxWithdrawLeverage),
        b"last_set_global_time" => Parsed(Field::LastSetGlobalTime),
        b"lnsgt" => Parsed(Field::Lnsgt),
        b"usdc_ntl_scale" => Parsed(Field::UsdcNtlScale),
        b"isolated_external" => Parsed(Field::IsolatedExternal),
        b"isolated_oracle" => Parsed(Field::IsolatedOracle),
        b"moh" => Parsed(Field::Moh),
        b"znfn" => Parsed(Field::Znfn),
        _ => Parsed(Field::Ignore),
    }
}

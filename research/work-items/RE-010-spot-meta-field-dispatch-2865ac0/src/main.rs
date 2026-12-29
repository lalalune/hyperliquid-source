#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    SpotInfos,
    TokenInfos,
    TokenIdToToken,
    CanonicalTokens2,
    AllowDuplicateTokenNames,
    TokenToApproxUsdcPxs,
    LiquidBaseTokens,
    TokenNameToCanonicalDeployer,
    TokenToFirstTimeEnabledAsQuote,
    LiquidQuoteTokens,
    QuoteTokenToStatus,
    Outr,
    Ta2,
    Dtl,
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
        b"spot_infos" => Parsed(Field::SpotInfos),
        b"token_infos" => Parsed(Field::TokenInfos),
        b"token_id_to_token" => Parsed(Field::TokenIdToToken),
        b"canonical_tokens2" => Parsed(Field::CanonicalTokens2),
        b"allow_duplicate_token_names" => Parsed(Field::AllowDuplicateTokenNames),
        b"token_to_approx_usdc_pxs" => Parsed(Field::TokenToApproxUsdcPxs),
        b"liquid_base_tokens" => Parsed(Field::LiquidBaseTokens),
        b"token_name_to_canonical_deployer" => Parsed(Field::TokenNameToCanonicalDeployer),
        b"token_to_first_time_enabled_as_quote" => Parsed(Field::TokenToFirstTimeEnabledAsQuote),
        b"liquid_quote_tokens" => Parsed(Field::LiquidQuoteTokens),
        b"quote_token_to_status" => Parsed(Field::QuoteTokenToStatus),
        b"outr" => Parsed(Field::Outr),
        b"ta2" => Parsed(Field::Ta2),
        b"dtl" => Parsed(Field::Dtl),
        _ => Parsed(Field::Ignore),
    }
}

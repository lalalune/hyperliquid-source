use ext::LookupError;

#[inline(never)]
pub fn resolve_owned_asset(exchange: &ExchangeCh7c0, coin: &String) -> Result<usize, LookupError> {
    Ok(resolve_pair(exchange, coin)?.0)
}

// Keep the selected row available to the lookup caller. Resume projects
// just the asset and later selects a clearinghouse by the numeric PDI.
#[inline(always)]
fn resolve_pair<'a>(
    exchange: &'a ExchangeCh7c0,
    coin: &String,
) -> Result<(usize, &'a Clearinghouse), LookupError> {
    if coin.len() <= 100 {
        let rows = &exchange.chs;
        let row = ext::named_row(rows, coin.split_once(':').map_or("", |(prefix, _)| prefix))?;
        Ok((ext::named_asset(coin, row)?, row))
    } else {
        Err(LookupError::TooLong)
    }
}

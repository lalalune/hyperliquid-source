use ext::LookupError;

#[inline(never)]
pub fn resolve_owned_asset(exchange: &ExchangeCh7c0, coin: &String) -> Result<usize, LookupError> {
    if coin.len() > 100 {
        return Err(LookupError::TooLong);
    }
    let prefix = coin.split_once(':').map_or("", |(prefix, _)| prefix);
    let row = ext::named_row(&exchange.chs, prefix)?;
    Ok(ext::named_asset(coin, row)?)
}

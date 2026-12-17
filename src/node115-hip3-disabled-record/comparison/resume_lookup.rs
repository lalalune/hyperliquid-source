// External lookup boundaries used by the exchange comparison. Only the
// observed error variants are constructed. Reserve fixes the result niche.
#[repr(u16)]
#[derive(Debug)]
pub enum LookupError {
    ReservedZero([u8; 6]) = 0,
    MissingCoin(String) = 0x68,
    UnknownDex = 0x156,
    TooLong = 0x158,
    Reserve([u64; 13]) = 0x1a1,
}

#[inline(never)]
pub fn named_row<'a>(
    rows: &'a Vec<Clearinghouse>,
    prefix: &str,
) -> Result<&'a Clearinghouse, LookupError> {
    if prefix.is_empty() {
        return Ok(rows.first().ok_or(L1Err::UnknownPdi).unwrap());
    }
    rows.iter()
        .find(|row| row.kind_niche != i64::MIN && row.schema.name == prefix)
        .ok_or(LookupError::UnknownDex)
}

#[inline(never)]
pub fn named_asset(coin: &str, row: &Clearinghouse) -> Result<usize, LookupError> {
    for (index, meta) in row.metas.iter().enumerate() {
        let asset = row.pdi * 10_000 + index;
        if coin == meta.name {
            return Ok(asset);
        }
    }
    Err(LookupError::MissingCoin(coin.to_owned()))
}

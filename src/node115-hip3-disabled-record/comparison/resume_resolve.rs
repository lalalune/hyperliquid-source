// Resume arm after admission. The caller transfers ownership of the coin.
// Keep the miss payload independent of the consumed input.
#[derive(Debug)]
enum LookupError {
    TooLong,
    UnknownDex,
    MissingCoin(String),
}

#[inline(never)]
fn resolve_asset(rows: &[Clearinghouse], coin: &str) -> Result<usize, LookupError> {
    if coin.len() > 100 {
        return Err(LookupError::TooLong);
    }
    let prefix = coin.split_once(':').map_or("", |(prefix, _)| prefix);
    let row = if prefix.is_empty() {
        rows.first().expect("missing main clearinghouse")
    } else {
        rows.iter()
            .find(|row| row.kind_niche != i64::MIN && row.schema.name == prefix)
            .ok_or(LookupError::UnknownDex)?
    };
    if !row.metas.is_empty() {
        let base = row.pdi.checked_mul(10000).expect("asset base overflow");
        for (index, meta) in row.metas.iter().enumerate() {
            let asset = base.checked_add(index).expect("asset overflow");
            if meta.name == coin {
                return Ok(asset);
            }
        }
    }
    Err(LookupError::MissingCoin(coin.to_owned()))
}

fn resume_coin(
    exchange: &mut ExchangeCh7c0,
    coin: String,
    deployer: [u8; 20],
    stake: impl FnOnce(&ExchangeCh7c0, [u8; 20], u8) -> Reply,
    output: &mut [u8; 128],
) -> Option<String> {
    let mut scratch = [0; 112];
    match resolve_asset(&exchange.chs, &coin) {
        Ok(asset) => {
            scratch[8..16].copy_from_slice(&asset.to_le_bytes());
            resume_dispatch(exchange, asset, deployer, stake, &mut scratch, output);
            None
        }
        Err(error) => {
            let (tag, payload) = match error {
                LookupError::TooLong => (0x158u16, None),
                LookupError::UnknownDex => (0x156, None),
                LookupError::MissingCoin(name) => (0x68, Some(name)),
            };
            scratch[..2].copy_from_slice(&tag.to_le_bytes());
            dispatch_error(output, &scratch);
            payload
        }
    }
}

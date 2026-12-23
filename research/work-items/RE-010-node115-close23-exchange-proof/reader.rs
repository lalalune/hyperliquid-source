// MIT. RE-010 #3919. Read the packed record before any clock projection.
use exchange::bole_reserve::{ReserveRecord, BOLE_SCALE};

pub fn record_utilization(record: &ReserveRecord) -> Result<f64, abi::BoleReserveErr> {
    Ok(ratio(record)? as f64 / BOLE_SCALE as f64)
}

#[inline(always)]
fn ratio(record: &ReserveRecord) -> Result<u64, abi::BoleMathErr> {
    fn amount(shares: u64, index: u64, borrow: bool) -> Result<u64, abi::BoleMathErr> {
        let product = u128::from(index) * u128::from(shares);
        let unit = u128::from(BOLE_SCALE);
        let amount = if borrow {
            product.div_ceil(unit)
        } else {
            product / unit
        };
        let wei = u64::try_from(amount).map_err(|_| abi::BoleMathErr::Overflow)?;
        if shares == 0 && wei != 0 {
            return Err(abi::BoleMathErr::Zero);
        }
        Ok(wei)
    }
    let word = |at: usize| u64::from_le_bytes(record.0[at..at + 8].try_into().unwrap());
    let debt = amount(word(0x40), word(0x58), true);
    let deposits = amount(word(0x60), word(0x78), false);
    let (debt, deposits) = (debt?, deposits?);
    let scaled = if deposits == 0 {
        0
    } else {
        let ratio = u128::from(debt) * u128::from(BOLE_SCALE) / u128::from(deposits);
        u64::try_from(ratio)
            .map_err(|_| abi::BoleMathErr::Overflow)?
            .min(BOLE_SCALE)
    };
    Ok(scaled)
}

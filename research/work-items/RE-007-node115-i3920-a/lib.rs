use dex_registry::{registry::*, schema::DexMetadata};

#[derive(Debug, PartialEq)]
pub enum Failure {
    Registry(RegistryError),
    InvalidClock,
    BeforeStart,
    InvertedPrices,
    AboveCap { token: u64 },
    Insufficient { token: u64 },
}
impl From<RegistryError> for Failure {
    fn from(e: RegistryError) -> Self {
        Self::Registry(e)
    }
}

pub struct Auction {
    pub context: RegistrationContext,
    pub width_ms: u64,
    pub index: u64,
    pub opening: u64,
    pub floor: u64,
}
#[derive(Debug, PartialEq)]
pub struct Charge {
    pub price: u64,
    pub token: u64,
    pub reserve: bool,
}

impl Auction {
    // Unix time, ordinary non-leap seconds. InvalidClock is a model boundary.
    fn dynamic(&self, now: (u64, u32)) -> Result<u64, Failure> {
        let start = self
            .width_ms
            .checked_mul(self.index)
            .ok_or(Failure::InvalidClock)?;
        if now.1 >= 1_000_000_000 || start > 0x292f57ce8accbff || now.0 > 0x292f57ce8accbff / 1000 {
            return Err(Failure::InvalidClock);
        }
        let base = (start / 1000, (start % 1000) as u32 * 1_000_000);
        if now < base {
            return Err(Failure::BeforeStart);
        }
        let ns = now.1 as i64 - base.1 as i64;
        let whole = (now.0 - base.0) as i64 + ns.div_euclid(1_000_000_000);
        let secs = whole as f64 + ns.rem_euclid(1_000_000_000) as f64 / 1e9;
        node115_price_core::quote_from_rounded_word(
            (secs * 1000.).round().to_bits(),
            self.width_ms,
            self.opening,
            self.floor,
        )
        .map_err(|_| Failure::InvertedPrices)
    }
}

// After the Existing lookup, before stake or any write. The balance lookup
// is lazy and keyed by caller (possibly a delegate) and the selected token.
pub fn admit(
    registration: &AssetRegistration,
    metadata: &DexMetadata,
    assets: u64,
    cap: Option<u64>,
    auction: &Auction,
    now: (u64, u32),
    balance: impl FnOnce([u8; 20], u64) -> Option<(u64, u64)>,
) -> Result<Option<Charge>, Failure> {
    let ctx = auction.context;
    let present = u64::from(cap.is_some());
    let value = cap.unwrap_or_default();
    registration.check_helper_prefix(present, value, ctx.tag)?;
    let fee = registration.existing_registration_fee(metadata, assets, present, value, ctx.tag)?;
    let RegistrationFee::Charge { reserve, .. } = fee else {
        return Ok(None);
    };
    let (price, token) = match fee.fixed_charge(ctx)? {
        Some(pair) => pair,
        None => (auction.dynamic(now)?, ctx.token),
    };
    if !reserve && cap.is_some_and(|limit| price > limit) {
        return Err(Failure::AboveCap { token });
    }
    if !registration_charge_affordable(balance(registration.caller, token), price) {
        return Err(Failure::Insufficient { token });
    }
    Ok(Some(Charge {
        price,
        token,
        reserve,
    }))
}

#[cfg(test)]
mod tests;

//! Arm 80 of the node #115 router. The direct and timed handlers share
//! the IPv4 reader, clock conversion and auction quote at 0x3be5790.
use crate::{
    accounts::AccountState,
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT,
    selection::{load, ActionView, DispatchError, HandlerContext, HandlerResult},
    set_referrer::Moment,
};
use action_wire::Address;
use std::net::Ipv4Addr;

/// The fields accessed by this action in one 0x50-byte auction slot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Slot {
    pub paid: Option<u64>,
    pub bucket_millis: u64,
    pub bucket_id: u64,
    pub start_price: u64,
    pub token: usize,
    pub floor: u64,
    pub ip: Option<Ipv4Addr>,
}

impl Slot {
    pub fn quote(&self, now: Option<Moment>) -> Result<u64, DispatchError> {
        use DispatchError::{InvalidAuctionTime, MissingTime, Rejected};
        if self.paid.is_some() {
            return Err(Rejected(0x18c));
        }
        // 0x14c2c50 uses the unsigned product as Unix milliseconds.
        let ms = self.bucket_millis.saturating_mul(self.bucket_id);
        let day = i32::try_from(719_163 + ms / 86_400_000).map_err(|_| InvalidAuctionTime)?;
        let start = Moment::new(
            day,
            (ms / 1000 % 86400) as u32,
            (ms % 1000) as u32 * 1_000_000,
        )
        .ok_or(InvalidAuctionTime)?;
        let (days, seconds, nanos) = now.ok_or(MissingTime)?.parts();
        if (days, seconds, nanos) < start.parts() {
            return Err(Rejected(0x18d));
        }
        // 0x162a290 normalizes the subsecond difference before the
        // two separate binary64 conversions and the final millisecond round.
        let ns = i64::from(nanos) - i64::from(start.parts().2);
        let secs = i64::from(days - day) * 86_400 + i64::from(seconds) - i64::from(start.parts().1)
            + ns.div_euclid(1_000_000_000);
        let elapsed = secs as f64 + ns.rem_euclid(1_000_000_000) as f64 / 1_000_000_000.0;
        let rounded = (elapsed * 1000.0).round();
        node115_price_core::quote_from_rounded_word(
            rounded.to_bits(),
            self.bucket_millis,
            self.start_price,
            self.floor,
        )
        .map_err(|_| Rejected(0xc4))
    }
}

impl AccountState {
    pub(crate) fn gossip_bid<R>(
        &mut self,
        user: Address,
        action: &ActionView<'_>,
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        use DispatchError::{GasAboveMaximum, InsufficientGas, Overflow, Rejected};
        let index = load(action.bytes, 0x30, 8)?;
        if index >= LIMIT {
            return Err(Overflow(index));
        }
        let capped = load(action.bytes, 8, 8)? & 1 != 0;
        let max_gas = load(action.bytes, 0x10, 8)?;
        if capped && max_gas >= LIMIT {
            // 0x285d335 stores the option discriminant.
            return Err(Overflow(1));
        }
        let ip = std::str::from_utf8(action.bounded_string(0x18, 15)?)
            .ok()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .ok_or(Rejected(0xbe))?;
        let slot = self
            .gossip_slots
            .as_mut()
            .ok_or(Rejected(0x197))?
            .get_mut(index as usize)
            .ok_or(Rejected(0x198))?;
        let price = slot.quote(context.now)?;
        let token = slot.token;
        if capped && price > max_gas {
            return Err(GasAboveMaximum { price, token });
        }
        let spot = &mut self.rewards.spot;
        let balance = spot.user_states.get(&user).and_then(|row| row.get(&token));
        let (total, hold) = balance.map_or((0, 0), |b| (b.total, b.hold));
        let reserved = hold
            .checked_add(price)
            .filter(|&v| v <= total)
            .ok_or(InsufficientGas { price, token })?;
        // 0x3bf4b00 checks the token even for a free bid. Its failure
        // reaches 0x28b5328, which only initializes the error tag.
        if token >= spot.tokens.len() {
            return Err(Rejected(0x18f));
        }
        let balance = spot
            .user_states
            .entry(user)
            .or_default()
            .entry(token)
            .or_default();
        balance.hold = reserved;
        slot.paid = Some(price);
        balance
            .apply_delta(token, true, price, false, |_| None)
            .expect("the reservation covers the debit");
        let fees = spot.token_fees_collected.entry(token).or_default();
        *fees = fees.saturating_add(price);
        slot.ip = Some(ip);
        Ok(HandlerResult::Success)
    }
}

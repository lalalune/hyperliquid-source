//! ValidatorL1UpdateReferenceOracle, 0x2bf1e90. Price conversion and the
//! submission writes are in the prices module.
mod marks;
mod prices;
use crate::{
    selection::{
        load, ActionView, Admission, DispatchError,
        DispatchError::{InvalidReference, InvalidRows, InvalidText, MissingTime, Rejected},
        HandlerContext,
    },
    set_referrer::Moment,
};
use action_wire::Address;
use l1_shared::decimal_scaler::{scale_decimal_to_u64, Decimal96, ScalerMode};
pub use marks::{MarkAverage, PerpBook};
pub use prices::*;
use std::collections::BTreeMap;

#[derive(Default)]
pub struct ReferenceContext {
    /// The first clearinghouse's +0x160 +0x20, in either map representation.
    pub previous: BTreeMap<Address, Moment>,
    /// First clearinghouse's +0x50 and market names in vector order.
    pub dex_index: usize,
    pub names: Vec<Vec<u8>>,
    /// Clearinghouse +0x160. Each price key has independent per-validator rows.
    pub submissions: BTreeMap<ReferenceKey, Series>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub original: Address,
    pub now: Moment,
    /// The two optional six-decimal scalar keys, in native key order.
    pub scalars: [Option<u64>; 2],
    /// Maps passed in RCX and R9. Values are still decimals at this boundary.
    pub prices: [BTreeMap<usize, Decimal96>; 2],
    pub input_counts: [u16; 2],
}

// 0x366f170 adds 2.5 seconds to the previous timestamp, with a clamp
// at the final representable calendar instant. Equality is allowed.
fn too_soon(previous: Moment, now: Moment) -> bool {
    let (days, seconds, nanos) = previous.parts();
    let nanos = nanos + 500_000_000;
    let seconds = seconds + 2 + nanos / 1_000_000_000;
    let next = (
        days + (seconds / 86_400) as i32,
        seconds % 86_400,
        nanos % 1_000_000_000,
    );
    now.parts() < next.min((95_745_399, 86_399, 999_999_999))
}

fn scalar(action: &ActionView<'_>, offset: usize) -> Result<Option<u64>, DispatchError> {
    if load(action.bytes, offset, 8)? == 1 << 63 {
        return Ok(None);
    }
    let decimal = HandlerContext::decimal(action.text(offset)?)?;
    // 0x2bf2723 and 0x2bf285a both discard the scaler error and join
    // the zero-result exits at the 0xad store in 0x2bf29ad.
    let scaled =
        scale_decimal_to_u64(decimal, ScalerMode::RoundHalfEven, 6).map_err(|_| Rejected(0xad))?;
    if scaled.value == 0 {
        return Err(Rejected(0xad));
    }
    Ok(Some(scaled.value))
}

impl ReferenceContext {
    /// Apply the tail of a successful exchange update. The continuation
    /// must finish the price operations first. The projected user counters
    /// are the qwords at bucket +0x10 in the map rooted at exchange +0x968.
    pub fn finish(&mut self, update: Update, counters: &mut BTreeMap<Address, u64>) {
        // 0x366f8cd stores the time even when there are no scalar rows.
        self.previous.insert(update.original, update.now);
        if let Some(counter) = counters.get_mut(&update.original) {
            let [first, second] = update.input_counts.map(u64::from);
            // 0x2bf26cb uses the incoming lengths, before market resolution.
            let cost = 2 + 2 * ((first + second) / 20);
            *counter = counter.saturating_sub(cost);
        }
    }

    // 0x4528e00 looks up the key before checking the length of its price.
    // The host supplies the logical ordered contents of each native map.
    fn prices(
        &self,
        action: &ActionView<'_>,
        start: usize,
        count: usize,
    ) -> Result<BTreeMap<usize, Decimal96>, DispatchError> {
        let mut result = BTreeMap::new();
        let mut previous = None;
        for index in start..start + count {
            let row = index * 48;
            let text = |field: usize| {
                let at = action.bytes.len() + row + field;
                let len = load(action.rows, row + field + 16, 8)?;
                let value = action.detached_string(at, len, 100)?;
                std::str::from_utf8(value).map_err(|_| InvalidText(at))
            };
            let key = text(0)?;
            if previous.is_some_and(|last| last >= key) {
                return Err(InvalidRows);
            }
            previous = Some(key);
            let position = self
                .names
                .iter()
                .position(|name| name == key.as_bytes())
                .ok_or(Rejected(0x68))?;
            let market = self
                .dex_index
                .checked_mul(10_000)
                .and_then(|base| base.checked_add(position))
                .ok_or(InvalidReference(0x50))?;
            result.insert(market, HandlerContext::decimal(text(24)?)?);
        }
        Ok(result)
    }
}

impl Admission<'_> {
    pub(crate) fn reference_update(
        &self,
        action: &ActionView<'_>,
        original: Address,
        context: &HandlerContext,
    ) -> Result<Update, DispatchError> {
        if !context.validators.contains(&original) {
            return Err(Rejected(0x2c));
        }
        if self.state.dexes.is_empty() {
            return Err(InvalidReference(0x7c8));
        }
        let oracle = &context.reference_oracle;
        let now = context.now.ok_or(MissingTime)?;
        if oracle
            .previous
            .get(&original)
            .is_some_and(|&prev| too_soon(prev, now))
        {
            return Err(Rejected(0x7c));
        }
        let scalars = [scalar(action, 0x48)?, scalar(action, 0x60)?];
        let count = |offset| {
            let n = load(action.bytes, offset, 8)?;
            if n > 10_000 {
                return Err(Rejected(0x158));
            }
            Ok(n as usize)
        };
        let first = count(0x20)?;
        let second = count(0x40)?;
        if action.rows.len() != (first + second) * 48 {
            return Err(InvalidRows);
        }
        Ok(Update {
            original,
            now,
            scalars,
            prices: [
                oracle.prices(action, 0, first)?,
                oracle.prices(action, first, second)?,
            ],
            input_counts: [first as u16, second as u16],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_oracle_update_counts_inputs_and_never_creates_a_counter() {
        let mut context = ReferenceContext::default();
        let mut counters = BTreeMap::new();
        let original = [1; 20];
        let mut update = Update {
            original,
            now: Moment::new(719_163, 0, 0).unwrap(),
            scalars: [None, None],
            prices: Default::default(),
            input_counts: [0; 2],
        };
        context.finish(update.clone(), &mut counters);
        assert!(counters.is_empty());
        assert_eq!(context.previous[&original], update.now);
        counters.insert([2; 20], 123);
        for (first, second, cost) in [
            (0, 0, 2),
            (19, 0, 2),
            (19, 1, 4),
            (0, 39, 4),
            (20, 20, 6),
            (10_000, 10_000, 2002),
        ] {
            update.input_counts = [first, second];
            update.now = Moment::new(719_164, first.into(), second.into()).unwrap();
            counters.insert(original, cost + 1);
            context.finish(update.clone(), &mut counters);
            assert_eq!(context.previous[&original], update.now);
            assert_eq!(counters[&original], 1);
            context.finish(update.clone(), &mut counters);
            assert_eq!(counters[&original], 0);
            assert_eq!(counters[&[2; 20]], 123);
        }
    }
}

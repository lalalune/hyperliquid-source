//! Spot event projections at #115 0x51821b0 (filtered) and 0x5182640 (live).
use super::dispatch::Taken;
use std::alloc::Layout;

pub struct Token {
    pub size_decimals: u8,
    pub wei_decimals: u8,
}

pub struct Pair {
    pub base: u64,
    pub quote: u64,
}

pub struct Tables<'a> {
    pub pairs: &'a [Pair],
    pub tokens: &'a [Token],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Pair,
    Literal(Layout),
    Token,
    Decimals,
}

pub enum Side {
    First(u64),
    Second(u64),
}

pub struct Status {
    pub price: Option<f64>,
    pub symbol: String,
    pub trigger: Option<(f64, u8)>,
    pub sizes: [f64; 2],
    pub scaled: f64,
    pub minutes: u64,
    pub word: u64,
    pub tail: [u8; 20],
    pub flags: [u8; 3],
}

fn symbol(
    index: u64,
    side: Option<Side>,
    allocate: impl FnOnce(Layout) -> bool,
) -> Result<String, Error> {
    const OFFSET: u64 = 100_000_000;
    let id = match side {
        Some(side) => {
            let (series, digit) = match side {
                Side::First(n) => (n, 0),
                Side::Second(n) => (n, 1),
            };
            series.saturating_mul(10).saturating_add(OFFSET + digit)
        }
        None => index,
    };
    Ok(match id {
        0 => {
            let literal = "PURR/USDC";
            let layout = Layout::for_value(literal);
            let mut name = String::new();
            if !allocate(layout) || name.try_reserve_exact(literal.len()).is_err() {
                return Err(Error::Literal(layout));
            }
            name.push_str(literal);
            name
        }
        OFFSET.. => format!("#{}", id - OFFSET),
        _ => format!("@{id}"),
    })
}

// The complete #115 table uses successive binary64 multiplies, including
// the rounding difference from the nearest decimal power at exponent 25.
const POWERS: [f64; 256] = {
    let mut out = [1.; 256];
    let mut i = 1;
    while i < out.len() {
        out[i] = out[i - 1] * 10.;
        i += 1;
    }
    out
};

impl Tables<'_> {
    /// The side lookup receives the base token before either token check.
    // Keep the standalone builder measurable by the spot-status comparison.
    #[inline(never)]
    pub fn build(
        &self,
        row: &Taken,
        lookup: impl FnOnce(u64) -> Option<Side>,
    ) -> Result<Status, Error> {
        self.build_with_literal(row, lookup, |_| true)
    }

    #[inline(always)]
    fn build_with_literal(
        &self,
        row: &Taken,
        lookup: impl FnOnce(u64) -> Option<Side>,
        allocate: impl FnOnce(Layout) -> bool,
    ) -> Result<Status, Error> {
        let index = row.selection();
        let pair = self.pairs.get(index as usize).ok_or(Error::Pair)?;
        let symbol = symbol(index, lookup(pair.base), allocate)?;
        let token = |id: u64| self.tokens.get(id as usize).ok_or(Error::Token);
        project(
            row,
            symbol,
            1e8,
            || Ok(token(pair.base)?.size_decimals),
            || {
                token(pair.quote)?
                    .wei_decimals
                    .checked_sub(token(pair.base)?.size_decimals)
                    .ok_or(Error::Decimals)
            },
        )
    }
}

impl Taken {
    pub(crate) fn selection(&self) -> u64 {
        match self {
            Self::Live(w) => w[0],
            Self::Filtered(v) => v.selection,
        }
    }
}

/// Shared active fields of the four status builders. Metadata reads are
/// lazy because zero sizes and an absent live price bypass their checks.
pub(crate) fn project<E>(
    row: &Taken,
    symbol: String,
    live_divisor: f64,
    size_decimals: impl Fn() -> Result<u8, E>,
    price_decimals: impl FnOnce() -> Result<u8, E>,
) -> Result<Status, E> {
    let (fields, second, scaled, trigger, tail) = match row {
        Taken::Live(w) => (&w[1..], w[6], w[7] as f64 / live_divisor, None, &w[10..]),
        Taken::Filtered(v) => (
            &v.suffix[..],
            0,
            0.,
            Some((v.prefix[0], v.prefix[1] as u8)),
            &v.suffix[5..],
        ),
    };
    let size = |n: u64| {
        if n == 0 {
            return Ok(0.);
        }
        Ok(n as f64 / POWERS[size_decimals()? as usize])
    };
    let sizes = [size(fields[0])?, size(second)?];
    let rounded = (f64::from_bits(fields[1]) * 1000.).round();
    let minutes = if rounded.is_finite() {
        rounded as u64 / 60_000
    } else {
        0
    };
    let raw = fields[2];
    let (price, trigger) = if raw == 0 && trigger.is_none() {
        (None, None)
    } else {
        let exponent = price_decimals()?;
        let divisor = POWERS[exponent as usize];
        (
            (raw != 0).then(|| raw as f64 / divisor),
            trigger.map(|(n, tag)| (n as f64 / divisor, tag)),
        )
    };
    let flags = fields[3].to_le_bytes();
    let mut block = [0; 24];
    for (chunk, word) in block.chunks_exact_mut(8).zip(tail) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    let offset = if trigger.is_some() { 0 } else { 4 };
    let bytes = block[offset..offset + 20].try_into().unwrap();
    Ok(Status {
        price,
        symbol,
        trigger,
        sizes,
        scaled,
        minutes,
        word: fields[4],
        tail: bytes,
        flags: [flags[2], flags[0], flags[1]],
    })
}

use super::dispatch::{Event, State, try_dispatch};
use std::collections::BTreeMap;

/// Logical unique-key projections of the maps at book +72 and +216.
/// A series stores the base token for each of its two sides.
pub struct Series {
    pub by_token: BTreeMap<u64, u64>,
    pub sides: BTreeMap<u64, [u64; 2]>,
}

impl Series {
    /// #115 0x3c087b0. Both the absent tag and inconsistent back
    /// references select the ordinary symbol in the two spot builders.
    pub fn lookup(&self, base: u64) -> Option<Side> {
        let id = *self.by_token.get(&base)?;
        let &[first, second] = self.sides.get(&id)?;
        if first == base {
            Some(Side::First(id))
        } else if second == base {
            Some(Side::Second(id))
        } else {
            None
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DispatchError<E> {
    Missing,
    Build(Error),
    Append(E),
}

impl Tables<'_> {
    /// Spot visitors only. Build after the take and before vector growth.
    /// A stop leaves earlier events visible and deferred keys out of the heap.
    pub fn dispatch<E>(
        &self,
        series: &Series,
        state: &mut State,
        wanted: u64,
        moment: [u8; 12],
        append: impl FnMut(Event<Status>) -> Result<(), E>,
    ) -> Result<(), DispatchError<E>> {
        self.dispatch_with_literal(series, state, wanted, moment, |_| true, append)
    }

    /// Only the fixed symbol uses the direct nine-byte allocation at
    /// 0x51825a1 or 0x5182aba. A rejection stops after take and before
    /// token validation. Formatter allocations are outside this hook.
    pub fn dispatch_with_literal<E>(
        &self,
        series: &Series,
        state: &mut State,
        wanted: u64,
        moment: [u8; 12],
        mut allocate: impl FnMut(Layout) -> bool,
        mut append: impl FnMut(Event<Status>) -> Result<(), E>,
    ) -> Result<(), DispatchError<E>> {
        try_dispatch(state, wanted, |state, address, key| {
            let row = state.take(address, key).ok_or(DispatchError::Missing)?;
            let status = self
                .build_with_literal(&row, |base| series.lookup(base), &mut allocate)
                .map_err(DispatchError::Build)?;
            append(Event {
                tag: 4,
                status,
                reason: (1 << 63) + 1,
                key,
                moment,
                address: *address,
            })
            .map_err(DispatchError::Append)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_symbol_before_token_check() {
        let tables = Tables {
            pairs: &[Pair { base: 0, quote: 1 }],
            tokens: &[],
        };
        let mut words = [0; 13];
        words[1] = 1;
        let row = Taken::Live(words);
        assert_eq!(
            tables.build_with_literal(&row, |_| None, |_| false).err(),
            Some(Error::Literal(Layout::from_size_align(9, 1).unwrap()))
        );
        assert_eq!(
            tables
                .build_with_literal(&row, |_| Some(Side::First(0)), |_| panic!())
                .err(),
            Some(Error::Token)
        );
    }
}

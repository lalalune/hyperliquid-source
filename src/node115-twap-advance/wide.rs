//! 0x5182640. Project the two lookup tables as key/value maps.
//! Only unique, valid entries are modeled. Hash bucket layout is external.
use super::{Detail, Request, SCALE, Started, Tracker, append, packed_millis};
use std::collections::BTreeMap;

pub struct Spot<'a> {
    pub pairs: &'a [[u64; 2]],
    /// Token bytes +72 and +73 of stride 344.
    pub decimals: &'a [[u8; 2]],
    pub links: &'a BTreeMap<u64, u64>,
    pub sides: &'a BTreeMap<u64, [u64; 2]>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Pair,
    Token,
    Precision,
}

impl Spot<'_> {
    fn name(&self, pair: u64, base: u64) -> Vec<u8> {
        const OFFSET: u64 = 100_000_000;
        let linked = self.links.get(&base).and_then(|&id| {
            let side = self
                .sides
                .get(&id)?
                .iter()
                .position(|&token| token == base)?;
            Some(id.saturating_mul(10).saturating_add(OFFSET + side as u64))
        });
        match linked.unwrap_or(pair) {
            0 => b"PURR/USDC".to_vec(),
            n if n < OFFSET => format!("@{n}").into_bytes(),
            n => format!("#{}", n - OFFSET).into_bytes(),
        }
    }

    pub fn describe(
        &self,
        r: &Request,
        millis: u64,
        filled: u64,
        value: u64,
    ) -> Result<Detail, Error> {
        let &[base, quote] = self.pairs.get(r.asset as usize).ok_or(Error::Pair)?;
        let name = self.name(r.asset, base);
        let token = |i: u64| self.decimals.get(i as usize).ok_or(Error::Token);
        let amount = |n: u64| -> Result<f64, Error> {
            if n == 0 {
                return Ok(0.0);
            }
            Ok(n as f64 / SCALE[token(base)?[0] as usize])
        };
        let total = amount(r.total)?;
        let filled = amount(filled)?;
        let ms = (r.duration * 1000.).round();
        let price = if r.price == 0 {
            None
        } else {
            let exponent = token(quote)?[1]
                .checked_sub(token(base)?[0])
                .ok_or(Error::Precision)?;
            Some(r.price as f64 / SCALE[exponent as usize])
        };
        Ok(Detail {
            name,
            price,
            total,
            filled,
            millis,
            marker: 2,
            value: value as f64 / 100_000_000.,
            minutes: if ms.is_finite() {
                ms as u64 / 60_000
            } else {
                0
            },
            user: r.user,
            flags: [r.flags[2], r.flags[0], r.flags[1]],
        })
    }

    pub fn start_with_event(
        &self,
        tracker: &mut Tracker,
        events: &mut Vec<Started>,
        r: Request,
    ) -> Result<(), Error> {
        let [date, seconds, nanos] = r.time;
        let ms = packed_millis::convert(date, seconds, nanos).clamped;
        let detail = self.describe(&r, ms, 0, 0)?;
        append(tracker, events, r, detail);
        Ok(())
    }
}

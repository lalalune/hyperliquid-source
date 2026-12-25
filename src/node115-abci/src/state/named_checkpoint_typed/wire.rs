//! Successful named-format value paths of 0x5480950 and 0x5481900.
//! Named records use fixmap or map16. Collections use arrays, including maps
//! whose elements are two-item arrays in the key order stored by #115.
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use node115_checkpoint_clock_text::{render_checkpoint_clock, time_producer::DateTime};

use super::super::state_gas_auctions::GasAuction;
use super::super::state_guards::{BucketGuard, ErrDurGuard};
use super::super::state_maps::{EvmUserState, ScheduledCancel, StakingLink, Wei};
use super::super::state_records::{
    Address, BackstopLiquidatorParams, Hip3Limits, ParentVaultState, User,
};
use super::super::state_scalars::duration_ok;
use super::super::state_trackers::{
    DeterministicEma, Float, Hyperliquidity, MultiSigSigners, OraclePx, OracleSnapshot, Point, Px,
    Range, ReserveAccumulator, Seconds, Spot, Sz, UsdcNtl,
};
use super::super::state_vaults::Ntl;

pub(super) type Result = std::result::Result<(), ()>;

pub(super) struct Writer<'a>(pub(super) &'a mut Vec<u8>);

impl Writer<'_> {
    pub(super) fn nil(&mut self) -> Result {
        self.0.push(0xc0);
        Ok(())
    }

    pub(super) fn text(&mut self, value: &str) -> Result {
        let n = u32::try_from(value.len()).map_err(|_| ())?;
        match n {
            0..=31 => self.0.push(0xa0 | n as u8),
            32..=255 => self.0.extend_from_slice(&[0xd9, n as u8]),
            256..=65535 => {
                self.0.push(0xda);
                self.0.extend_from_slice(&(n as u16).to_be_bytes());
            }
            _ => {
                self.0.push(0xdb);
                self.0.extend_from_slice(&n.to_be_bytes());
            }
        }
        self.0.extend_from_slice(value.as_bytes());
        Ok(())
    }

    pub(super) fn array(&mut self, count: usize) -> Result {
        let n = u32::try_from(count).map_err(|_| ())?;
        match n {
            0..=15 => self.0.push(0x90 | n as u8),
            16..=65535 => {
                self.0.push(0xdc);
                self.0.extend_from_slice(&(n as u16).to_be_bytes());
            }
            _ => {
                self.0.push(0xdd);
                self.0.extend_from_slice(&n.to_be_bytes());
            }
        }
        Ok(())
    }

    pub(super) fn map(&mut self, count: usize) -> Result {
        let count = u16::try_from(count).map_err(|_| ())?;
        if count < 16 {
            self.0.push(0x80 | count as u8);
        } else {
            self.0.push(0xde);
            self.0.extend_from_slice(&count.to_be_bytes());
        }
        Ok(())
    }

    pub(super) fn record<const N: usize>(&mut self, fields: [(&str, &dyn Encode); N]) -> Result {
        self.map(N)?;
        for (name, value) in fields {
            self.text(name)?;
            value.encode(self)?;
        }
        Ok(())
    }

    // Omitted fields change the map count, in contrast to a present nil.
    pub(super) fn sparse<const N: usize>(
        &mut self,
        fields: [(&str, Option<&dyn Encode>); N],
    ) -> Result {
        self.map(fields.iter().filter(|(_, v)| v.is_some()).count())?;
        for (name, value) in fields {
            if let Some(value) = value {
                self.text(name)?;
                value.encode(self)?;
            }
        }
        Ok(())
    }
}

pub(super) trait Encode {
    fn encode(&self, w: &mut Writer<'_>) -> Result;
}

impl Encode for u64 {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        match *self {
            0..=127 => w.0.push(*self as u8),
            128..=255 => w.0.extend_from_slice(&[0xcc, *self as u8]),
            256..=65535 => {
                w.0.push(0xcd);
                w.0.extend_from_slice(&(*self as u16).to_be_bytes());
            }
            65536..=0xffff_ffff => {
                w.0.push(0xce);
                w.0.extend_from_slice(&(*self as u32).to_be_bytes());
            }
            _ => {
                w.0.push(0xcf);
                w.0.extend_from_slice(&self.to_be_bytes());
            }
        }
        Ok(())
    }
}

impl Encode for NonZeroU64 {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        self.get().encode(w)
    }
}

macro_rules! unsigned {
    ($($value:ty),*) => {
        $(impl Encode for $value {
            fn encode(&self, w: &mut Writer<'_>) -> Result {
                self.0.encode(w)
            }
        })*
    };
}
unsigned!(Spot, Wei, Ntl, UsdcNtl, Sz, Px);

impl Encode for bool {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.0.push(0xc2 | u8::from(*self));
        Ok(())
    }
}

impl Encode for Float {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.0.push(0xcb);
        w.0.extend_from_slice(&self.0.to_be_bytes());
        Ok(())
    }
}

impl Encode for Seconds {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        if !duration_ok(self.0) {
            return Err(());
        }
        Float(self.0).encode(w)
    }
}

impl Encode for String {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.text(self)
    }
}

impl Encode for &str {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.text(self)
    }
}

impl Encode for DateTime {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        let text = render_checkpoint_clock(
            self.date.packed as u32,
            self.seconds_of_day,
            self.nanoseconds,
        )
        .ok_or(())?;
        w.text(text.as_str())
    }
}

fn non_epoch(t: &DateTime) -> Option<&dyn Encode> {
    // Both the EVM state row and the price row suppress this particular clock.
    let epoch = t.date.packed >> 13 == 1970
        && (t.date.packed >> 4) & 0x1ff == 1
        && t.seconds_of_day == 0
        && t.nanoseconds == 0;
    (!epoch).then_some(t)
}

impl Encode for User {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        const HEX: &[u8] = b"0123456789abcdef";
        w.0.extend_from_slice(&[0xd9, 42, b'0', b'x']);
        for b in self.0 {
            w.0.push(HEX[(b >> 4) as usize]);
            w.0.push(HEX[(b & 15) as usize]);
        }
        Ok(())
    }
}

// Exchange slot 44, unlike the identically sized User, uses bin8.
impl Encode for Address {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.0.extend_from_slice(&[0xc4, 20]);
        w.0.extend_from_slice(&self.0);
        Ok(())
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        match self {
            None => w.nil(),
            Some(v) => v.encode(w),
        }
    }
}

impl<T: Encode> Encode for Vec<T> {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.array(self.len())?;
        self.iter().try_for_each(|v| v.encode(w))
    }
}

impl<T: Encode, const N: usize> Encode for [T; N] {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.array(N)?;
        self.iter().try_for_each(|v| v.encode(w))
    }
}

impl<T: Encode> Encode for BTreeSet<T> {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.array(self.len())?;
        self.iter().try_for_each(|v| v.encode(w))
    }
}

impl<A: Encode, B: Encode> Encode for (A, B) {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.array(2)?;
        self.0.encode(w)?;
        self.1.encode(w)
    }
}

impl<K: Encode, V: Encode> Encode for BTreeMap<K, V> {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.array(self.len())?;
        for (key, value) in self {
            w.array(2)?;
            key.encode(w)?;
            value.encode(w)?;
        }
        Ok(())
    }
}

impl Encode for BucketGuard {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([
            ("last_bucket", &self.last_bucket),
            ("bucket_millis", &self.bucket_millis),
        ])
    }
}

impl Encode for ErrDurGuard {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([
            ("err_duration", &Seconds(self.err_duration)),
            ("first_err_time", &self.first_err_time),
            ("last_err_time", &self.last_err_time),
        ])
    }
}

impl Encode for GasAuction {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([
            ("bucket_guard", &self.bucket_guard),
            ("start_gas_wei", &self.start_gas_wei),
            ("end_gas_wei", &self.end_gas_wei),
            ("token", &self.token),
            (
                "initial_gas_to_last_auction_gas_ratio",
                &self.initial_gas_to_last_auction_gas_ratio,
            ),
            ("min_gas", &self.min_gas),
        ])
    }
}

impl Encode for ParentVaultState {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([("mptc", &self.mptc), ("ptc", &self.ptc)])
    }
}

impl Encode for Hip3Limits {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([
            ("total_oi_cap2", &self.total_oi_cap2),
            ("oi_sz_cap_per_perp", &self.oi_sz_cap_per_perp),
            ("max_transfer_ntl2", &self.max_transfer_ntl2),
            (
                "max_under_initial_margin_transfer_ntl2",
                &self.max_under_initial_margin_transfer_ntl2,
            ),
            ("daily_px_range", &self.daily_px_range),
            (
                "max_n_users_with_positions",
                &self.max_n_users_with_positions,
            ),
        ])
    }
}

impl Encode for BackstopLiquidatorParams {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([
            ("m", &self.m.code()),
            ("half_life", &self.half_life.map(Seconds)),
            ("max_slippage", &Float(self.max_slippage)),
            ("max_n_depositors", &self.max_n_depositors),
        ])
    }
}

impl Encode for ScheduledCancel {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.sparse([
            ("t", self.t.as_ref().map(|t| t as &dyn Encode)),
            ("n", (self.n != 0).then_some(&self.n)),
        ])
    }
}

impl Encode for EvmUserState {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.sparse([
            ("g", (self.g != 0).then_some(&self.g)),
            ("t", (self.t != 0).then_some(&self.t)),
            ("b", self.b.then_some(&self.b)),
            ("T", non_epoch(&self.clock)),
        ])
    }
}

impl Encode for StakingLink {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        let (variant, key, user) = match self {
            Self::Requested { staking_user } => ("Requested", "staking_user", staking_user),
            Self::TradingUser { staking_user } => ("TradingUser", "staking_user", staking_user),
            Self::StakingUser { trading_user } => ("StakingUser", "trading_user", trading_user),
        };
        w.0.push(0x81);
        w.text(variant)?;
        w.record([(key, user)])
    }
}

impl Encode for Hyperliquidity {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([
            ("spot_to_range", &self.spot_to_range),
            ("ensure_order_bucket_guard", &self.ensure_order_bucket_guard),
        ])
    }
}

impl Encode for Range {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([("order_sz", &self.order_sz), ("points", &self.points)])
    }
}

impl Encode for Point {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.sparse([
            ("o", self.o.as_ref().map(|v| v as &dyn Encode)),
            ("p", Some(&self.p)),
        ])
    }
}

impl Encode for MultiSigSigners {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([
            ("authorizedUsers", &self.authorized_users),
            ("threshold", &self.threshold),
        ])
    }
}

impl Encode for ReserveAccumulator {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([
            ("spot", &self.spot),
            ("order_ntl", &self.order_ntl),
            ("max_px", &self.max_px),
            ("ema", &self.ema),
        ])
    }
}

impl Encode for DeterministicEma {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([
            ("num", &self.num),
            ("denom", &self.denom),
            ("decay_duration", &self.decay_duration),
            ("last_sample_time", &self.last_sample_time),
            ("n_samples", &self.n_samples),
        ])
    }
}

impl Encode for OracleSnapshot {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.record([("pxs2", &self.pxs2)])
    }
}

impl Encode for OraclePx {
    fn encode(&self, w: &mut Writer<'_>) -> Result {
        w.sparse([
            ("u", non_epoch(&self.last_update_time)),
            ("p", Some(&self.px)),
            ("d", Some(&self.daily_px)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::state_scalars::Cursor;
    use super::super::exchange::Keys;
    use super::{Encode, Writer};

    #[test]
    fn named_header_matches_both_map16_headers_in_the_replayed_envelope() {
        let frame = include_bytes!(
            "../../../../../research/work-items/RE-009-node115-abci-typed-checkpoint/populated.rmp"
        );
        let mut bytes = Vec::new();
        let mut writer = Writer(&mut bytes);
        writer.map(1).unwrap();
        writer.text("exchange").unwrap();
        writer.map(59).unwrap();
        writer.text("locus").unwrap();
        writer.map(17).unwrap();
        assert_eq!(bytes.as_slice(), &frame[..bytes.len()]);

        for (at, count) in [(0, 1), (10, 59), (19, 17)] {
            let mut c = Cursor { bytes: frame, at };
            let keys = Keys::start(&mut c).unwrap();
            assert_eq!(keys.left, count);
            assert_eq!(c.at, at + if count > 15 { 3 } else { 1 });
        }
        for bytes in [
            &[0xde][..],
            &[0xde, 0],
            &[0xde, 0, 15],
            &[0xdf, 0, 0, 0, 16],
        ] {
            assert!(Keys::start(&mut Cursor { bytes, at: 0 }).is_err());
        }
    }

    #[test]
    fn sparse_header_counts_only_present_members_on_the_fixmap_boundary() {
        let names = [
            "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p",
        ];
        for present in [0, 15, 16] {
            let mut bytes = Vec::new();
            let mut fields = names.map(|name| (name, Some(&1u64 as &dyn Encode)));
            for field in &mut fields[present..] {
                field.1 = None;
            }
            Writer(&mut bytes).sparse(fields).unwrap();
            if present == 16 {
                assert_eq!(&bytes[..3], &[0xde, 0, 16]);
                let mut full = Vec::new();
                Writer(&mut full)
                    .record(names.map(|name| (name, &1u64 as &dyn Encode)))
                    .unwrap();
                assert_eq!(bytes, full);
            } else {
                assert_eq!(bytes[0], 0x80 | present as u8);
            }
            let mut c = Cursor {
                bytes: &bytes,
                at: 0,
            };
            let mut keys = Keys::start(&mut c).unwrap();
            for (index, name) in names.into_iter().enumerate() {
                assert_eq!(
                    keys.take::<u64>(&mut c, name).unwrap(),
                    (index < present).then_some(1)
                );
            }
            assert_eq!(keys.left, 0);
            assert_eq!(c.at, bytes.len());
        }
        let mut out = Vec::new();
        assert!(Writer(&mut out).map(65536).is_err());
        assert!(out.is_empty());
    }
}

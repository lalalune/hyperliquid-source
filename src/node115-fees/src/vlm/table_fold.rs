use super::{
    OverflowSink, ScaledVlm, UserAddress, UserVolumeTotals, VolumeHash, lookup_row, probe_rows,
    volume_lanes,
};

/// Resolved #115 map. Rows start at the +8 pointer. For multi-row maps
/// index_storage starts at the lowest bucket address and includes the
/// controls at the +24 pointer and their mirrored tail.
pub struct VolumeMap<'a, const N: usize> {
    pub header: &'a [u8; 72],
    pub rows: &'a [[u8; N]],
    pub index_storage: &'a [u8],
}

fn word(bytes: &[u8], offset: usize) -> usize {
    usize::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

impl<const N: usize> VolumeMap<'_, N> {
    fn totals(&self, key: &UserAddress, scaled: usize) -> Option<UserVolumeTotals> {
        self.lookup(key).map(|row| volume_lanes(row, scaled))
    }

    fn lookup(&self, key: &UserAddress) -> Option<&[u8; N]> {
        let rows = &self.rows[..word(self.header, 16)];
        lookup_row(rows, key, N - 24, || {
            let count = word(self.header, 32).checked_add(1).unwrap();
            let (slots, controls) = self.index_storage.split_at(count.checked_mul(8).unwrap());
            let hash = VolumeHash::from_table(self.header).address(key);
            probe_rows(hash, key, rows, controls, count, |i| {
                word(slots, slots.len() - (i + 1) * 8)
            })
        })
    }
}

/// Seeded single-user fold at 0x561dba0. Perp maps are in DEX order
/// (+0x60 within each 0x510 record), followed by spot at state +0x3f0.
/// Invalid lengths, masks and out-of-range candidates panic.
pub fn fold_volume_maps(
    initial: ScaledVlm,
    key: &UserAddress,
    perps: &[VolumeMap<'_, 152>],
    spot: &VolumeMap<'_, 112>,
    (perp_default, spot_default): (UserVolumeTotals, UserVolumeTotals),
    sink: &mut impl OverflowSink,
) -> ScaledVlm {
    fold_maps(
        initial,
        key,
        perps,
        spot,
        || perp_default,
        || spot_default,
        sink,
    )
}

/// Fold a user against resolved #115 tables using the initialized records
/// selected at 0x561dc38 and 0x561dd4c. Each guard is reached after the
/// corresponding lookup, including hits. No perp guard runs for zero DEXs.
pub fn fold_user_maps(
    initial: ScaledVlm,
    key: &UserAddress,
    perps: &[VolumeMap<'_, 152>],
    spot: &VolumeMap<'_, 112>,
    sink: &mut impl OverflowSink,
) -> ScaledVlm {
    use super::{RawVlm, defaults::*};
    use std::sync::LazyLock;

    static PERP: LazyLock<PerpDefault> = LazyLock::new(perp_default);
    static SPOT: LazyLock<SpotDefault> = LazyLock::new(spot_default);
    fold_maps(
        initial,
        key,
        perps,
        spot,
        || UserVolumeTotals {
            scaled: ScaledVlm(PERP.scaled),
            raw: RawVlm(PERP.raw),
        },
        || UserVolumeTotals {
            scaled: ScaledVlm(SPOT.scaled),
            raw: RawVlm(SPOT.raw),
        },
        sink,
    )
}

fn fold_maps(
    initial: ScaledVlm,
    key: &UserAddress,
    perps: &[VolumeMap<'_, 152>],
    spot: &VolumeMap<'_, 112>,
    perp_default: impl Fn() -> UserVolumeTotals,
    spot_default: impl FnOnce() -> UserVolumeTotals,
    sink: &mut impl OverflowSink,
) -> ScaledVlm {
    let mut total = UserVolumeTotals::default();
    for map in perps {
        total.accumulate(map.totals(key, 80).unwrap_or(perp_default()), sink);
    }
    total.accumulate(spot.totals(key, 64).unwrap_or(spot_default()), sink);
    initial.sat_add(total.scaled, sink)
}

impl VolumeMap<'_, 56> {
    /// #115 0x560f185..0x560f1fd. Resolve the batch row before folding
    /// the leading user. Its storage is read only after that fold returns.
    pub fn tag_four_volume<'a>(
        &self,
        leading: &UserAddress,
        storage: impl FnOnce(u64) -> &'a [[u8; 64]],
        perps: &[VolumeMap<'_, 152>],
        spot: &VolumeMap<'_, 112>,
        sink: &mut impl OverflowSink,
    ) -> ScaledVlm {
        let row = self.lookup(leading);
        let seed = fold_user_maps(ScaledVlm::ZERO, leading, perps, spot, sink);
        let remaining = super::VolumeSegments {
            leading_tag: 0,
            leading: *leading,
            range_tag: 1,
            first: &[],
            middle: super::batch_storage(row, storage),
            last: &[],
        };
        remaining.fold_maps(seed, perps, spot, sink)
    }
}

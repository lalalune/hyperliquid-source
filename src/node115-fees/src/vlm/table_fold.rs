use super::{
    OverflowSink, ScaledVlm, UserAddress, UserVolumeTotals, VolumeHash, lookup_volume, probe_rows,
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
    fn totals(
        &self,
        key: &UserAddress,
        scaled: usize,
        fallback: UserVolumeTotals,
    ) -> UserVolumeTotals {
        let rows = &self.rows[..word(self.header, 16)];
        lookup_volume(rows, key, N - 24, scaled, fallback, || {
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
    let mut total = UserVolumeTotals::default();
    for map in perps {
        total.accumulate(map.totals(key, 80, perp_default), sink);
    }
    total.accumulate(spot.totals(key, 64, spot_default), sink);
    initial.sat_add(total.scaled, sink)
}

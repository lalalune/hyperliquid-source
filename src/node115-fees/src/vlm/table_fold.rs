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

    pub(crate) fn lookup(&self, key: &UserAddress) -> Option<&[u8; N]> {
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

impl VolumeMap<'_, 48> {
    /// Resolve DEX +0x3c0 for the HIP-3 table branch of 0x44896f0.
    /// Empty and single-row tables bypass the index. For larger tables
    /// 0x3ed2910 compares the full asset at row +0x28 after a tag hit.
    ///
    /// # Panics
    /// Truncated storage, invalid masks, out-of-bounds candidates or a
    /// probe cycle without an empty marker indicate a corrupt snapshot.
    pub fn fill_scale(&self, asset: u64) -> crate::credit::FillScaleSource {
        let rows = &self.rows[..word(self.header, 16)];
        let matches = |i: usize| rows[i][40..] == asset.to_le_bytes();
        let index = match rows.len() {
            0 => None,
            1 => matches(0).then_some(0),
            _ => {
                let count = word(self.header, 32).checked_add(1).unwrap();
                let (slots, controls) = self.index_storage.split_at(count.checked_mul(8).unwrap());
                let hash = VolumeHash::from_table(self.header).asset(asset);
                super::probe_index(
                    hash,
                    controls,
                    count,
                    |i| word(slots, slots.len() - (i + 1) * 8),
                    matches,
                )
            }
        };
        crate::credit::FillScaleSource::Hip3Table(index.map(|i| {
            let row = &rows[i];
            (f64::from_le_bytes(row[..8].try_into().unwrap()), row[8])
        }))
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

/// Outcomes of the two indirect calls at 0x3bf4e3b and 0x3bf4e56.
/// A missing first result skips even the metadata bounds check.
#[derive(Clone, Copy)]
pub enum SpotQuote {
    Missing,
    Converted(Option<u64>),
}

impl VolumeMap<'_, 112> {
    /// #115 0x3bf4cb0. Resolve the leading user's first collection.
    /// Ring storage is in physical order. For the sentinel representation
    /// supply the ordered key/value pairs returned by 0x37c4880 instead.
    /// The name resolver indexes the metadata table and must bounds-check.
    pub fn spot_base<'a, 'b, 'c>(
        &self,
        user: &UserAddress,
        ring: impl FnOnce(u64) -> &'a [[u8; 32]],
        ordered: impl FnOnce(u64, u64) -> &'b [(u64, u64)],
        quote: impl FnMut(u64, u64) -> SpotQuote,
        name: impl FnMut(u64) -> &'c [u8],
        sink: &mut impl OverflowSink,
    ) -> u64 {
        self.spot_entries(
            user,
            ring,
            |root, height, count| ordered(root, height)[..count].iter().copied(),
            quote,
            name,
            sink,
        )
    }

    pub(crate) fn spot_entries<'a, 'c, I: Iterator<Item = (u64, u64)>>(
        &self,
        user: &UserAddress,
        ring: impl FnOnce(u64) -> &'a [[u8; 32]],
        ordered: impl FnOnce(u64, u64, usize) -> I,
        mut quote: impl FnMut(u64, u64) -> SpotQuote,
        mut name: impl FnMut(u64) -> &'c [u8],
        sink: &mut impl OverflowSink,
    ) -> u64 {
        let Some(row) = self.lookup(user) else {
            // The initialized miss record has an empty first collection.
            return 0;
        };
        let mut total = 0u64;
        let mut add = |asset: u64, amount: u64| {
            let value = if asset == 0 {
                amount / 100
            } else {
                let SpotQuote::Converted(result) = quote(asset, amount) else {
                    return;
                };
                let value = result.unwrap_or(0);
                if asset == 1 || name(asset) == b"HYPE" {
                    value
                } else {
                    value.min(10_000_000_000_000_000)
                }
            };
            total = total.checked_add(value).unwrap_or_else(|| {
                sink.report(node115_assets::qtys::OverflowKind::UnsignedAdd);
                u64::MAX
            });
        };
        let capacity = word(row, 0);
        let pointer = word(row, 8) as u64;
        let count = word(row, 24);
        if capacity == 1 << 63 {
            if pointer != 0 && count != 0 {
                for (asset, amount) in ordered(pointer, word(row, 16) as u64, count) {
                    add(asset, amount);
                }
            }
        } else if count != 0 {
            assert!(count <= capacity);
            let mut head = word(row, 16);
            if head >= capacity {
                head -= capacity;
            }
            assert!(head < capacity);
            let rows = &ring(pointer)[..capacity];
            for item in rows[head..].iter().chain(&rows[..head]).take(count) {
                add(word(item, 0) as u64, word(item, 8) as u64);
            }
        }
        total
    }
}

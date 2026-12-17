//! Physical spot valuation inputs for the account base at 0x3bf4cb0.
use crate::{
    UserAddress,
    spot_index::SpotIndex,
    spot_members::{MemberBooks, PhysicalBooks},
    spot_ordered::OrderedBalances,
    spot_routes::SpotRoutes,
    vlm::VolumeMap,
};
use node115_assets::qtys::OverflowSink;

pub struct SpotValuation<'a> {
    pub routes: &'a SpotRoutes<'a>,
    pub indices: &'a [SpotIndex<'a>; 3],
    pub reader: &'a MemberBooks<'a, PhysicalBooks<'a>>,
}

impl SpotValuation<'_> {
    // 0x3bf4e82 checks length before touching the name allocation.
    fn cap_name(&self, asset: u64) -> &[u8] {
        let token = &self.routes.metadata[asset as usize];
        if token[64..72] != 4u64.to_le_bytes() {
            return &[];
        }
        let address = u64::from_le_bytes(token[56..64].try_into().unwrap());
        &(self.reader.books.resolve)(address).expect("missing four-byte token name")[..4]
    }

    /// Like VolumeMap::spot_base, requires coherent resolved backing.
    /// The resolver covers book nodes, ring allocations and token names.
    /// Invalid selected records panic. Unselected records need no backing.
    pub fn account_base<'r, 't>(
        &self,
        map: &VolumeMap<'_, 112>,
        user: &UserAddress,
        ring: impl FnOnce(u64) -> &'r [[u8; 32]],
        ordered: impl FnOnce(u64, u64) -> &'t [(u64, u64)],
        sink: &mut impl OverflowSink,
    ) -> u64 {
        self.from_entries(
            map,
            user,
            ring,
            |root, height, count| ordered(root, height)[..count].iter().copied(),
            sink,
        )
    }

    /// Resolve the account's own balance allocations from the same
    /// snapshot as the selected books. No ordered scratch list is needed.
    pub fn physical_account_base(
        &self,
        map: &VolumeMap<'_, 112>,
        user: &UserAddress,
        sink: &mut impl OverflowSink,
    ) -> u64 {
        let resolve = self.reader.books.resolve;
        self.from_entries(
            map,
            user,
            |address| {
                resolve(address)
                    .expect("missing balance ring")
                    .as_chunks::<32>()
                    .0
            },
            |root, height, count| OrderedBalances::new(root, height, count, resolve),
            sink,
        )
    }

    fn from_entries<'r, I: Iterator<Item = (u64, u64)>>(
        &self,
        map: &VolumeMap<'_, 112>,
        user: &UserAddress,
        ring: impl FnOnce(u64) -> &'r [[u8; 32]],
        ordered: impl FnOnce(u64, u64, usize) -> I,
        sink: &mut impl OverflowSink,
    ) -> u64 {
        map.spot_entries(
            user,
            ring,
            ordered,
            |asset, amount| {
                self.reader
                    .value(self.routes, self.indices, asset, amount)
                    .expect("invalid spot valuation backing")
            },
            |asset| self.cap_name(asset),
            sink,
        )
    }
}

impl crate::solvency::TagFourTables<'_> {
    /// #115 0x560f1fd..0x560f50e. State starts at R12. The resolved maps
    /// must belong to this same snapshot in DEX order. As in physical_account_base,
    /// selected allocations must be valid. The remaining summary callback
    /// supplies the first signed word returned via 0x64e6d20 for this user.
    pub fn check_physical(
        &self,
        leading: &UserAddress,
        state: &[u8],
        pricing: &SpotValuation<'_>,
        mut summary: impl FnMut(&UserAddress, &[u8; 0x510]) -> i64,
        sink: &mut impl OverflowSink,
    ) -> Result<(), crate::solvency::TagFourFailure> {
        let word = |at: usize| u64::from_le_bytes(state[at..at + 8].try_into().unwrap());
        let resolve = pricing.reader.books.resolve;
        // Defer the allocation read until after the signed base check.
        let dexes = std::iter::once_with(|| {
            let count = word(0x7d0) as usize;
            assert_eq!(count, self.perps.len());
            if count == 0 {
                return &[][..];
            }
            let records = resolve(word(0x7c8)).expect("missing DEX allocation");
            &records.as_chunks::<0x510>().0[..count]
        })
        .flatten()
        .map(|row| {
            let amount = summary(leading, row);
            let scale = f64::from_le_bytes(row[0x4e0..0x4e8].try_into().unwrap());
            (amount, scale)
        });
        self.check_with_dex(
            leading,
            |p| {
                resolve(p)
                    .expect("missing batch allocation")
                    .as_chunks::<64>()
                    .0
            },
            |user, reports| pricing.physical_account_base(&self.spot, user, reports),
            dexes,
            (crate::ScaledVlm(word(0x790)), word(0x798) as i64),
            sink,
        )
    }
}

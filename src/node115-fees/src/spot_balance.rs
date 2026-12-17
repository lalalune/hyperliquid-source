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

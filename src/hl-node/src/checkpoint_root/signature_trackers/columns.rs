//! Compact column locations from the #115 map iterators. Tree nodes
//! may put the values before the keys and the parent after both.
use super::super::ring_maps::trees;
use super::{Reader, word};
use node115_abci::abci_hash::signature_tracker::NATIVE_MAP_TREE_TAG;

#[derive(Clone, Copy)]
pub(in crate::checkpoint_root) enum Collection {
    Votes,
    Groups,
    Pairs,
    Balances,
    Schedule,
    AddressTimes,
    ActionRecords,
    ActionAddresses,
    AddressDwords,
    Addresses,
    Members,
    Names,
    Tags,
    Heights,
    Digests,
    Keyed,
    Signers,
    Times,
    VtgRecords,
    VtgEntries,
    Hashes,
    NameGroups,
    TagGroups,
    Dwords,
    NameWords,
    NameDwords,
    NameOptionWords,
    NameFlags,
    HashTags,
    AddressTags,
    WordTags,
    Levels,
    LevelPairs,
    Accounts,
    AccountOrders,
    DexSeries,
    DexPositions,
    DexPositionsLeft,
    DexPositionsRight,
    DexDescriptions,
    StakeHistory,
    StakeValidators,
    StakeMembers,
    SpotOwners,
    SpotFirst,
    SpotSecond,
    LiquidityRanges,
    ReserveAccumulators,
    MscTags,
    MscOwners,
    BridgeTrackerFirstOuter,
    BridgeTrackerFourthOuter,
    BridgeEntries,
    BridgeTimes,
    CStakingAddr40,
    CStakingHashes,
    CStakingEvents,
}

impl Collection {
    pub(in crate::checkpoint_root) fn rows<'a>(
        self,
        reader: &mut Reader<'a>,
        field: &[u8],
    ) -> Option<Vec<(&'a [u8], &'a [u8])>> {
        // Ring stride and value offset, key width, then the tree tuple
        // (parent, keys, values, value width, count, edges). A zero
        // stride denotes the native 24-byte set header, with no tag.
        let (stride, offset, key, slots) = match self {
            Self::Votes => (304, 176, 176, (0xd10, 0x580, 0, 128, 0xd1a, 0xd20)), // 0x37cb3c0
            Self::Groups => (40, 0, 0, (0, 0x1c4, 8, 40, 0x1c2, 0x1c8)),          // 0x37cc960
            Self::Pairs => (64, 0, 0, (0x2c0, 0x2cc, 0, 64, 0x2ca, 0x2d0)),       // 0x37c7030
            // Slot 41. Its second map shares the Balances layout.
            Self::Schedule => (40, 16, 12, (0, 0x110, 8, 24, 0x196, 0x198)), // 0x37cdde0
            Self::AddressTimes => (32, 20, 20, (0, 8, 0xe4, 12, 0x16a, 0x170)), // 0x37c6000
            Self::StakeMembers | Self::Balances => (32, 24, 20, (0, 0x60, 8, 8, 0x13e, 0x140)), // 0x37c4430
            Self::Addresses => (20, 20, 20, (0, 8, 0xe8, 0, 0xe6, 0xe8)), // 0x37c5980
            Self::ActionAddresses => (0, 0, 20, (0, 8, 0, 0, 0xe6, 0xe8)), // 0x450ffc0
            Self::AddressDwords => (48, 24, 20, (0, 0x110, 8, 24, 0x1ee, 0x1f0)), // 0x37c3960
            Self::ActionRecords => (0, 0, 48, (0x210, 0, 0, 0, 0x21a, 0x220)), // 0x450eda0
            Self::Dwords => (0, 0, 4, (0, 8, 0, 0, 0x36, 0x38)),          // 0x45070f0
            Self::Members => (0, 0, 152, (0, 8, 0, 0, 0x692, 0x698)),     // 0x4507490
            Self::Names => (48, 24, 24, (0, 8, 0x110, 24, 0x21a, 0x220)), // 0x37c3fe0
            Self::Tags => (32, 24, 24, (0, 8, 0x114, 1, 0x112, 0x120)),   // 0x37c50e0
            // RE-009-node115-tracker-map-traversal, slots 56 and 57.
            Self::ReserveAccumulators | Self::Heights => (80, 8, 8, (0, 8, 0x60, 72, 0x37a, 0x380)), // 0x51362c0
            Self::Digests => (96, 32, 32, (0x420, 0x2c0, 0, 64, 0x42a, 0x430)), // 0x513cef0
            Self::StakeValidators | Self::Keyed => {
                (104, 32, 32, (0x160, 0, 0x168, 72, 0x482, 0x488))
            } // 0x51373b0
            Self::Signers => (96, 24, 20, (0, 0x320, 8, 72, 0x3fe, 0x400)),     // 0x513b200
            Self::Times => (24, 8, 8, (0, 8, 0x60, 12, 0xe6, 0xe8)),            // 0x5136b10
            // Slot 32. Hashes and addresses have zero-width values.
            Self::VtgRecords => (272, 0, 0, (0xbb0, 0xbbc, 0, 272, 0xbba, 0xbc0)), // 0x5137e70
            Self::VtgEntries => (304, 240, 240, (0xd10, 0x2c0, 0, 64, 0xd1a, 0xd20)), // 0x513ab90
            // Slot 32 P map fields. 0x37c50e0 reuses Tags above.
            Self::NameWords => (32, 24, 24, (0, 8, 0x110, 8, 0x16a, 0x170)), // 0x37cbc70
            // Slot 41, action 68. The values precede the keys in both trees.
            Self::NameOptionWords => (40, 24, 24, (176, 184, 0, 16, 450, 456)), // 0x37cd530
            Self::NameFlags => (56, 24, 24, (352, 360, 0, 32, 626, 632)),       // 0x37cad30
            Self::NameDwords => (32, 24, 24, (0, 8, 0x110, 4, 0x13e, 0x140)),   // 0x37cba50
            Self::HashTags => (33, 32, 32, (0x160, 0, 0x16c, 1, 0x16a, 0x178)), // 0x37c8be0
            Self::AddressTags => (21, 20, 20, (0, 8, 0xe8, 1, 0xe6, 0xf8)),     // 0x37c3350
            Self::WordTags => (16, 8, 8, (0, 8, 0x64, 1, 0x62, 0x70)),          // 0x37c3570
            Self::NameGroups => (72, 24, 24, (0x210, 0x218, 0, 48, 0x322, 0x328)), // 0x37cc510
            Self::TagGroups => (56, 8, 1, (0x210, 0x21c, 0, 48, 0x21a, 0x228)), // 0x37c96c0
            Self::Hashes => (32, 32, 32, (0x160, 0, 0x16c, 0, 0x16a, 0x170)),   // 0x513ba50
            // Non-book perpetual DEX maps, slot 1. The two outer address
            // maps share a layout but have distinct inner record widths.
            // Slot 18 iterators 0x51356d0, 0x5137810 and 0x5139a50
            // agree on these column locations and strides.
            Self::DexSeries => (32, 8, 8, (0, 8, 0x60, 24, 0x16a, 0x170)), // 0x37c4880
            Self::SpotOwners | Self::DexPositions => {
                (56, 24, 20, (0x160, 0x168, 0, 32, 0x246, 0x248))
            } // 0x37c3db0
            Self::SpotFirst | Self::DexPositionsLeft => {
                (112, 8, 8, (0, 8, 0x60, 104, 0x4da, 0x4e0))
            } // 0x37c78d0
            Self::SpotSecond | Self::DexPositionsRight => {
                (96, 8, 8, (0, 8, 0x60, 88, 0x42a, 0x430))
            } // 0x37c9e40
            Self::DexDescriptions => (120, 8, 8, (0x4d0, 0x4d8, 0, 112, 0x532, 0x538)), // 0x37c76a0
            // Slot 9 0x37c6220. The other two maps share the column
            // offsets of Keyed (0x37c5530) and Balances (0x37c4430).
            Self::StakeHistory => (56, 8, 8, (0x210, 0x218, 0, 48, 0x272, 0x278)),
            // Slot 22 0x37c9030. Slot 36 0x37c5760 shares Heights above.
            Self::LiquidityRanges => (40, 8, 8, (0x160, 0x168, 0, 32, 0x1c2, 0x1c8)),
            // Slot 58, outer Exchange msc. The second value has alignment 4.
            Self::MscTags => (40, 24, 20, (0xb0, 0xb8, 0, 16, 0x196, 0x198)), // 0x37c2ef0
            Self::MscOwners => (56, 20, 20, (0, 8, 0xe4, 36, 0x272, 0x278)),  // 0x37cc0c0
            // Order books, slot 2 iterator then slot 1 iterator.
            Self::Levels => (136, 8, 8, (0x580, 0x588, 0, 128, 0x5e2, 0x5e8)), // 0x5138500, 0x37c5dd0
            Self::LevelPairs => (24, 16, 16, (0xb0, 0, 0xb8, 8, 0x112, 0x118)), // 0x513e5d0, 0x37c4eb0
            Self::Accounts => (112, 24, 20, (0, 0x3d0, 8, 88, 0x4ae, 0x4b0)), // 0x5135280, 0x37c8560
            Self::AccountOrders => (224, 8, 8, (0, 8, 0x60, 216, 0x9aa, 0x9b0)), // 0x513dd30, 0x37c8e10
            // Slots 8 and 10 tree-backed maps (RE-009-i11359-compact-tree-maps-batch3).
            Self::BridgeTrackerFirstOuter => (136, 64, 64, (0x2c0, 0, 0x2c8, 72, 0x5e2, 0x5e8)), // 0x37c7af0
            Self::BridgeTrackerFourthOuter => (48, 8, 8, (0, 8, 0x60, 40, 0x21a, 0x220)), // 0x37ca060
            Self::BridgeEntries => (104, 64, 64, (0x2c0, 0, 0x2c8, 40, 0x482, 0x488)), // 0x37cb820
            Self::BridgeTimes => (48, 32, 32, (0x160, 0, 0x168, 12, 0x1ee, 0x1f0)),    // 0x37cbe90
            Self::CStakingAddr40 => (64, 24, 20, (0, 0x1c0, 8, 40, 0x29e, 0x2a0)),     // 0x37c6bf0
            Self::CStakingHashes => (160, 32, 32, (0x6e0, 0x580, 0, 128, 0x6ea, 0x6f0)), // 0x37c2cc0
            Self::CStakingEvents => (48, 20, 20, (0, 8, 0xe4, 28, 0x21a, 0x220)), // 0x37cab00
        };
        let tree = if stride == 0 {
            field.get(..24)?
        } else if word(field.get(..32)?, 0) == NATIVE_MAP_TREE_TAG {
            &field[8..32]
        } else {
            let width = slots.3;
            return reader
                .records(field, stride)?
                .into_iter()
                .map(|row| Some((row.get(..key)?, row.get(offset..offset + width)?)))
                .collect();
        };
        let mut out = vec![];
        if word(tree, 16) != 0 {
            trees::owned(tree, slots, key, reader.inputs, &mut reader.used, |k, v| {
                out.push((k, v));
                Some(())
            })?;
        }
        Some(out)
    }
}

//! Raw root subtree of the slot 32 `vtg` tracker (`0x57c0c70`).
//!
//! The slot visitor sends three fields through the runner `0x4e1bea0`: the
//! name string at `+0x00` into child 0, a zero-width field at `+0x38` into
//! child 1 (created as a branch with no children) and the records map at
//! `+0x18` (visitor `0x4da1ba0`, zero-sized keys) into child 2. A record is
//! 0x110 bytes (`0x534b990`): an `Option` of the 0xf0-byte value P at `+0x00`,
//! `None` when the dword there is 0x86, and a map from P to a 0x40-byte value
//! at `+0xf0` (`0x4d9ead0`). Evidence:
//! `research/work-items/RE-009-node115-vtg-record-root`.
//!
//! P is an enum of 114 variants visited by `0x4719570` into a branch of 156
//! children (`0x47194f0`): the fields of all variants take children 0..=154
//! in variant order, and child 155 receives LE64 of the variant index.
//! The original descriptor table is in RE-009-node115-vtg-p-variants.
//! Later VTG packets bind additional fields, including split-column maps
//! and vectors. All 114 table rows have a descriptor projection. Invalid
//! fields and unsupported inner tags still prevent construction.
use super::ReductionNode;
use super::signature_tracker::{Node, count};

/// Children of the P branch made by `0x47194f0`.
pub const P_CHILDREN: usize = 156;
/// Child that receives LE64 of the variant index (`0x9b`, descriptor `0x648f680`).
pub const P_DISCRIMINANT_CHILD: usize = 155;
/// Variant whose payload is P itself (offset 0, descriptor `0x6493f88`); its
/// tag qword holds its own data below 0x14.
pub const P_DATAFUL_VARIANT: u8 = 0x4d;

/// Field kind, from the visit function the field descriptor resolves to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PFieldKind {
    /// `0x1419d40`: one byte.
    U8,
    /// `0x14199b0`: eight bytes (LE64 of the stored qword).
    U64,
    /// `0x141b3c0`: the eight stored bytes.
    Raw8,
    /// `0x1419c90`: the four stored bytes.
    Raw4,
    /// `0x141b9b0`: twenty bytes.
    Address,
    /// `0x15b3fd0`: a branch of two children, the four bytes into child 0
    /// and LE64(0) into child 1.
    Tagged4,
    /// `0x459c980` or its copy `0x4507070` -> `0x141a8c0`: a byte string
    /// (capacity, pointer, length in P) written as LE64 of its length, then
    /// its bytes.
    Bytes,
    /// `0x45142f0`: an option of one byte; the byte 2 is `None`. The option
    /// kinds hand their payload and a discriminant to the two-list runner
    /// `0x41ae280`, which fills a branch of two children: `Some` appends the
    /// payload, written as [`Self::payload`], to child 0; child 1 receives
    /// LE64(1) for `Some` and LE64(0) for `None` (`.rodata` `0x459280` and
    /// `0x459348`, written by `0x14199b0`).
    OptionU8,
    /// `0x4512ff0`, `0x4514c70`: 0x10 bytes; the dword 1 at `+0` selects the
    /// qword at `+8`.
    OptionU64,
    /// `0x4512d70`: an option of a qword; the qword 0 is `None`.
    OptionRaw8,
    /// `0x4514170`: 8 bytes; the dword 1 at `+0` selects the dword at `+4`.
    OptionRaw4,
    /// `0x4514570`, `0x4513670`, `0x4514670`: an option of a byte string; the
    /// capacity `1 << 63` is `None`.
    OptionBytes,
    /// `0x451d0a0` -> `0x3c67a00`: a map of byte strings to byte strings, 0x20
    /// bytes in P (a ring of 0x30-byte entries, or a tree walked by
    /// `0x37c3fe0`). The visitor hands every key, every value and LE64 of the
    /// entry count to the three-list runner `0x41adc70`, which fills a branch
    /// of three children: the keys into child 0 and the values into child 1,
    /// each written as [`Self::Bytes`], and the count into child 2. An empty
    /// map leaves children 0 and 1 absent.
    MapBytes,
    /// `0x451d140` -> `0x3c56810` and `0x451d1a0` -> `0x3c5f2f0` (create
    /// `0x451cfe0`): the same with values of [`Self::OptionBytes`] (value
    /// visits `0x4513ff0` and `0x4514670`). Child 1 of the map's branch is
    /// then the branch of two of the option, which takes every value.
    MapBytesOptionBytes,
    /// 0x44ebe70 and 0x472ec60. The ordinal goes into child zero as LE64.
    Tag3,
    Tag4,
    /// 0x45144f0 uses byte 3 for the absent case.
    OptionTag3,
    /// 0x4718ad0. The first dword selects two words or no words.
    TaggedPair,
    /// 0x47151c0. Only tag 3 carries a second word.
    WordChoice,
    /// 0x45145f0. A nonzero first word selects both words in reverse order.
    OptionalReversePair,
    /// 0x44eade0 forwards 32 bytes to 0x141bb50.
    Raw32,
    /// 0x3c55910. Bytes keys and U64 values.
    MapBytesU64,
    /// 0x3c5fa70. Bytes keys and Raw4 values.
    MapBytesRaw4,
    /// 0x3c63a30, 0x3c66eb0. Bytes keys and U8 values.
    MapBytesU8,
    /// 0x3c67630. Raw32 keys and U8 values.
    MapRaw32U8,
    /// 0x3c51580. Address keys and U8 values.
    MapAddressU8,
    /// 0x3c5fe30. U64 keys and U8 values.
    MapU64U8,
    /// 0x459cee0 takes a byte string and a vector of word-byte pairs.
    NamedPairs,
    /// 0x45070f0 traverses a native tree of four-byte keys.
    Dwords,
    /// 0x4507910 and 0x45079b0 enumerate contiguous elements.
    Words,
    Addresses,
    /// 0x4719400. A dword of 2 selects no record.
    OptionalRecord,
    /// 0x471b7f0. A dword of 3 selects a single word instead.
    RecordChoice,
    /// 0x43d1450 ordinal, alone or under 0x4513870.
    Tag2,
    OptionTag2,
    /// 0x44f3810, 0x4732150 and 0x459cce0 pass one item per list.
    Group104,
    Group56,
    Group168,
    /// 0x472e500 selects six projections using the first word.
    BalanceChoice,
    /// 0x3c4e4b0 uses the same columns as the validator balances.
    MapAddressU64,
    /// 0x46716c0 is also used for both maps at P index 0x59.
    Group48,
    MapBytesGroup,
    MapTagGroup,
    /// 0x43d10f0, shared with child nine of the outer vote key.
    InnerVote,
    /// 0x459d000, reached through the option at 0x4513a70.
    OuterVote,
    OptionalVote,
    /// 0x44f51a0 tests the first string capacity against two sentinels.
    ThreeWay,
    /// 0x459cb40 takes six fields in its first case.
    Group88,
    /// 0x45139f0 and 0x4514370 test a byte before the payload.
    OptionTagged4,
    OptionAddress,
    /// 0x46f4cc0. The low twenty first-word values share one P field.
    InlineChoice,
    /// 0x46f4480 contains an ordinal, a word and an optional buffer.
    Group40,
    /// 0x4512f70 nests the four strings visited at 0x44eae50.
    OptionalStrings,
    FourStrings,
    /// A descriptor whose visitor is not mapped.
    Unmapped,
}

/// The discriminant child follows all payload children. The tuples
/// give child index, storage offset and field kind in visitor order.
pub struct PAlternative {
    pub discriminant: usize,
    pub fields: &'static [(usize, usize, PFieldKind)],
}

impl PFieldKind {
    pub fn alternative(self, tag: u8) -> Option<PAlternative> {
        use PFieldKind::*;
        match self {
            InlineChoice => Some(PAlternative {
                discriminant: 38,
                fields: match tag {
                    0 => &[(0, 8, U8)],
                    // The first option uses the low dword of P itself.
                    1 => &[
                        (1, 232, U64),
                        (2, 64, OptionBytes),
                        (3, 88, OptionalStrings),
                        (4, 0, OptionU64),
                        (5, 16, OptionU64),
                        (6, 32, OptionU64),
                        (7, 48, OptionU64),
                        (8, 184, OptionBytes),
                        (9, 208, OptionBytes),
                    ],
                    2 => &[(10, 8, OptionBytes)],
                    3 => &[
                        (11, 72, U64),
                        (12, 24, OptionBytes),
                        (13, 48, OptionBytes),
                        (14, 8, OptionU64),
                    ],
                    4 => &[(15, 8, U8)],
                    5 => &[(16, 8, U8)],
                    6 => &[(17, 8, U8)],
                    7 => &[(18, 8, Bytes)],
                    8 => &[(19, 48, Address), (20, 8, Group40)],
                    9 => &[(21, 8, U8)],
                    10 => &[(22, 8, U8)],
                    11 => &[(23, 8, U64)],
                    12 => &[(24, 8, U64)],
                    13 => &[(25, 8, U64)],
                    14 => &[
                        (26, 8, OptionU64),
                        (27, 24, OptionU64),
                        (28, 72, OptionRaw8),
                        (29, 40, OptionU64),
                        (30, 80, OptionRaw8),
                        (31, 56, OptionU64),
                        (32, 88, OptionRaw8),
                    ],
                    15 => &[(33, 8, U64)],
                    16 => &[(34, 8, U64), (35, 16, U64)],
                    17 => &[(36, 8, U64), (37, 16, U8)],
                    _ => return None,
                },
            }),
            OptionalStrings => Some(PAlternative {
                discriminant: 1,
                fields: match tag {
                    0 => &[],
                    1 => &[(0, 0, FourStrings)],
                    _ => return None,
                },
            }),
            ThreeWay => Some(PAlternative {
                discriminant: 10,
                fields: match tag {
                    0 => &[(0, 0, Group88), (1, 96, U8), (2, 88, U64)],
                    1 => &[
                        (3, 72, OptionTagged4),
                        (4, 24, OptionBytes),
                        (5, 48, OptionBytes),
                        (6, 77, U8),
                        (7, 99, OptionU8),
                        (8, 8, OptionU64),
                        (9, 78, OptionAddress),
                    ],
                    2 => &[],
                    _ => return None,
                },
            }),
            OptionalVote => Some(PAlternative {
                discriminant: 1,
                fields: match tag {
                    0 => &[],
                    1 => &[(0, 0, OuterVote)],
                    _ => return None,
                },
            }),
            OuterVote => Some(PAlternative {
                discriminant: 15,
                fields: match tag {
                    0 => &[(0, 8, Bytes)],
                    1 => &[(1, 9, Address), (2, 8, U8)],
                    2 => &[(3, 8, Bytes), (4, 32, Address)],
                    3 => &[(5, 8, Bytes), (6, 32, U8)],
                    4 => &[(7, 8, Bytes), (8, 32, U8)],
                    5 => &[(9, 0, InnerVote)],
                    6 => &[
                        (10, 8, U64),
                        (11, 16, Address),
                        (12, 36, Address),
                        (13, 56, Address),
                        (14, 76, Address),
                    ],
                    _ => return None,
                },
            }),
            BalanceChoice => Some(PAlternative {
                discriminant: 4,
                fields: match tag {
                    0 => &[(0, 8, Address)],
                    1 => &[(1, 8, U8)],
                    2 => &[(2, 0, MapAddressU64)],
                    3 | 4 => &[],
                    5 => &[(3, 8, U8)],
                    _ => return None,
                },
            }),
            _ => None,
        }
    }

    /// Number of value bytes of a fixed-width field; `None` for [`Self::Bytes`]
    /// (any length), the option kinds (see [`Self::payload`]) and
    /// [`Self::Unmapped`].
    pub const fn width(self) -> Option<usize> {
        match self {
            Self::U8 | Self::Tag2 | Self::Tag3 | Self::Tag4 => Some(1),
            Self::WordChoice | Self::OptionalReversePair => Some(16),
            Self::TaggedPair => Some(24),
            Self::OptionalRecord => Some(40),
            Self::RecordChoice => Some(48),
            Self::U64 | Self::Raw8 => Some(8),
            Self::Raw4 | Self::Tagged4 => Some(4),
            Self::Address => Some(20),
            Self::Raw32 => Some(32),
            Self::Bytes
            | Self::OptionU8
            | Self::OptionTag3
            | Self::OptionTag2
            | Self::Group104
            | Self::Group56
            | Self::Group168
            | Self::OptionU64
            | Self::OptionRaw8
            | Self::OptionRaw4
            | Self::OptionBytes
            | Self::MapBytes
            | Self::MapBytesOptionBytes
            | Self::MapBytesU64
            | Self::MapBytesRaw4
            | Self::MapBytesU8
            | Self::MapRaw32U8
            | Self::MapAddressU8
            | Self::MapU64U8
            | Self::NamedPairs
            | Self::Dwords
            | Self::Words
            | Self::Addresses
            | Self::BalanceChoice
            | Self::MapAddressU64
            | Self::Group48
            | Self::MapBytesGroup
            | Self::MapTagGroup
            | Self::InnerVote
            | Self::OuterVote
            | Self::OptionalVote
            | Self::ThreeWay
            | Self::Group88
            | Self::OptionTagged4
            | Self::OptionAddress
            | Self::Group40
            | Self::InlineChoice
            | Self::OptionalStrings
            | Self::FourStrings
            | Self::Unmapped => None,
        }
    }

    /// Size of the field in P (its descriptor's size); `None` if unmapped.
    pub const fn size(self) -> Option<usize> {
        match self {
            Self::U8
            | Self::OptionU8
            | Self::Tag2
            | Self::Tag3
            | Self::Tag4
            | Self::OptionTag2
            | Self::OptionTag3 => Some(1),
            Self::WordChoice | Self::OptionalReversePair => Some(16),
            Self::TaggedPair => Some(24),
            Self::OptionalRecord => Some(40),
            Self::RecordChoice => Some(48),
            Self::U64 | Self::Raw8 | Self::OptionRaw8 | Self::OptionRaw4 => Some(8),
            Self::Raw4 | Self::Tagged4 => Some(4),
            Self::Address => Some(20),
            Self::Raw32 => Some(32),
            Self::OptionU64 => Some(0x10),
            Self::NamedPairs | Self::Group48 => Some(48),
            Self::Group104 => Some(104),
            Self::Group56 => Some(56),
            Self::Group168 => Some(168),
            Self::Words | Self::Dwords | Self::Addresses | Self::Bytes | Self::OptionBytes => {
                Some(0x18)
            }
            Self::MapBytes
            | Self::MapBytesOptionBytes
            | Self::MapBytesU64
            | Self::MapBytesRaw4
            | Self::MapBytesU8
            | Self::MapRaw32U8
            | Self::MapAddressU8
            | Self::BalanceChoice
            | Self::MapAddressU64
            | Self::MapBytesGroup
            | Self::MapTagGroup
            | Self::MapU64U8 => Some(0x20),
            Self::InnerVote | Self::OuterVote | Self::OptionalVote => Some(176),
            Self::ThreeWay => Some(104),
            Self::Group88 => Some(88),
            Self::OptionTagged4 => Some(5),
            Self::OptionAddress => Some(21),
            Self::Group40 => Some(40),
            Self::InlineChoice => Some(240),
            Self::OptionalStrings | Self::FourStrings => Some(96),
            Self::Unmapped => None,
        }
    }

    /// Kind of the payload of an option kind; `None` for the other kinds.
    pub const fn payload(self) -> Option<PFieldKind> {
        match self {
            Self::OptionTagged4 => Some(Self::Tagged4),
            Self::OptionAddress => Some(Self::Address),
            Self::OptionU8 => Some(Self::U8),
            Self::OptionTag2 => Some(Self::Tag2),
            Self::OptionTag3 => Some(Self::Tag3),
            Self::OptionU64 => Some(Self::U64),
            Self::OptionRaw8 => Some(Self::Raw8),
            Self::OptionRaw4 => Some(Self::Raw4),
            Self::OptionBytes => Some(Self::Bytes),
            _ => None,
        }
    }

    /// Payload bytes that the stored option reads as `None`, so a `Some`
    /// payload cannot hold them (`0x45142f0` byte 2, `0x4512d70` qword 0).
    pub const fn none_payload(self) -> Option<&'static [u8]> {
        match self {
            Self::OptionU8 => Some(&[2]),
            Self::OptionTag2 => Some(&[2]),
            Self::OptionTag3 => Some(&[3]),
            Self::OptionRaw8 => Some(&[0; 8]),
            _ => None,
        }
    }

    /// Relative offsets in list order. The order of the fields in the
    /// capture differs from the order in which the runner consumes them.
    pub const fn group(self) -> Option<&'static [(usize, PFieldKind)]> {
        use PFieldKind::*;
        Some(match self {
            Group104 => &[
                (80, Address),
                (32, OptionBytes),
                (56, OptionBytes),
                (0, OptionU64),
                (16, OptionU64),
                (101, OptionU8),
                (102, OptionU8),
                (100, U8),
                (103, OptionTag2),
            ],
            Group56 => &[(0, Bytes), (53, U8), (24, Bytes), (48, Raw4), (52, Tag3)],
            Group40 => &[(32, Tag4), (24, U64), (0, OptionBytes)],
            FourStrings => &[(0, Bytes), (24, Bytes), (48, Bytes), (72, Bytes)],
            Group88 => &[
                (56, Tagged4),
                (0, Bytes),
                (24, Bytes),
                (80, U8),
                (48, U64),
                (60, Address),
            ],
            Group48 => &[
                (42, OptionTag3),
                (0, OptionU64),
                (16, OptionBytes),
                (40, OptionU8),
                (41, OptionU8),
            ],
            Group168 => &[
                (16, OptionBytes),
                (40, OptionBytes),
                (64, OptionBytes),
                (88, OptionBytes),
                (160, OptionU8),
                (112, OptionBytes),
                (0, OptionU64),
                (161, OptionU8),
                (136, OptionBytes),
            ],
            _ => return None,
        })
    }

    pub const fn is_mapped(self) -> bool {
        !matches!(self, Self::Unmapped)
    }

    /// Kinds of the keys and values of a map kind; `None` for the other kinds.
    pub const fn entry_kinds(self) -> Option<(PFieldKind, PFieldKind)> {
        match self {
            Self::MapBytesU64 => Some((Self::Bytes, Self::U64)),
            Self::MapBytesRaw4 => Some((Self::Bytes, Self::Raw4)),
            Self::MapBytesU8 => Some((Self::Bytes, Self::U8)),
            Self::MapRaw32U8 => Some((Self::Raw32, Self::U8)),
            Self::MapAddressU8 => Some((Self::Address, Self::U8)),
            Self::MapU64U8 => Some((Self::U64, Self::U8)),
            Self::MapAddressU64 => Some((Self::Address, Self::U64)),
            Self::MapBytesGroup => Some((Self::Bytes, Self::Group48)),
            Self::MapTagGroup => Some((Self::Tag2, Self::Group48)),
            Self::MapBytes => Some((Self::Bytes, Self::Bytes)),
            Self::MapBytesOptionBytes => Some((Self::Bytes, Self::OptionBytes)),
            _ => None,
        }
    }
}

use PFieldKind::{
    Address as A, Addresses, BalanceChoice, Bytes as S, Dwords, Group48, Group56, Group104,
    Group168, InnerVote, MapAddressU8, MapBytes as M, MapBytesGroup, MapBytesOptionBytes as MO,
    MapBytesRaw4, MapBytesU8, MapBytesU64, MapRaw32U8, MapTagGroup, MapU64U8, NamedPairs,
    OptionBytes as OS, OptionRaw4 as OR4, OptionRaw8 as OR8, OptionTag3, OptionU8 as OU8,
    OptionU64 as OU64, OptionalRecord, OptionalReversePair, OptionalVote, Raw4 as R4, Raw8 as R8,
    RecordChoice, Tag2, Tag3, Tag4, Tagged4 as T4, TaggedPair, U8, U64, WordChoice, Words,
};

/// First child and field kinds of each variant, in the order the variant's
/// arm hands its fields to the item-list helper (`arms.tsv`). A unit variant
/// lists the next free child and no fields.
pub const P_VARIANTS: [(u8, &[PFieldKind]); 114] = [
    (0x00, &[S]),
    (0x01, &[U64]),
    (0x02, &[MapBytesU64]),
    (0x03, &[S]),
    (0x04, &[U64]),
    (0x05, &[S]),
    (0x06, &[NamedPairs]),
    (0x07, &[MapBytesRaw4]),
    (0x08, &[MapBytesU8]),
    (0x09, &[U8]),
    (0x0a, &[Dwords]),
    (0x0b, &[U64]),
    (0x0c, &[MapBytesU8]),
    (0x0d, &[R8]),
    (0x0e, &[MapBytesU8]),
    (0x0f, &[U64]),
    (0x10, &[MapRaw32U8]),
    (0x11, &[MapAddressU8]),
    (0x12, &[]),
    (0x12, &[M]),
    (0x13, &[M]),
    (0x14, &[M]),
    (0x15, &[Words]),
    (0x16, &[U8]),
    (0x17, &[S]),
    (0x18, &[A, U8]),
    (0x1a, &[A, OR4]),
    (0x1c, &[A, U8]),
    (0x1e, &[A, U8]),
    (0x20, &[U8]),
    (0x21, &[Tag3, OptionalRecord]),
    (0x23, &[U64]),
    (0x24, &[Group104]),
    (0x25, &[R4, U8]),
    (0x27, &[Group56]),
    (0x28, &[S, OU64, A]),
    (0x2b, &[U64, Addresses, Addresses]),
    (0x2e, &[A, U8]),
    (0x30, &[OR8, OR8]),
    (0x32, &[PFieldKind::ThreeWay, A]),
    (0x34, &[]),
    (0x34, &[OU64]),
    (0x35, &[U64, S, S]),
    (0x38, &[A]),
    (0x39, &[U64]),
    (0x3a, &[U64]),
    (0x3b, &[U64]),
    (0x3c, &[U8]),
    (0x3d, &[A, U8]),
    (0x3f, &[T4, U8]),
    (0x41, &[R8]),
    (0x42, &[U64]),
    (0x43, &[S, OU64]),
    (0x45, &[U8]),
    (0x46, &[OS]),
    (0x47, &[U8, R8]),
    (0x49, &[A, U8]),
    (0x4b, &[U8]),
    (0x4c, &[U8]),
    (0x4d, &[U64]),
    (0x4e, &[U64]),
    (0x4f, &[U64, U8]),
    (0x51, &[U8]),
    (0x52, &[U8]),
    (0x53, &[OS, U64, U64]),
    (0x56, &[OS, U64]),
    (0x58, &[OS, U64]),
    (0x5a, &[OS, R8]),
    (0x5c, &[OS, U64]),
    (0x5e, &[U8]),
    (0x5f, &[MapU64U8]),
    (0x60, &[MapU64U8]),
    (0x61, &[U8, U64, U8]),
    (0x64, &[U8]),
    (0x65, &[U8]),
    (0x66, &[BalanceChoice]),
    (0x67, &[U8]),
    (0x68, &[PFieldKind::InlineChoice]),
    (0x69, &[U8]),
    (0x6a, &[]),
    (0x6a, &[OptionTag3, OS, OS, OU64]),
    (0x6e, &[S]),
    (0x6f, &[Tag3]),
    (0x70, &[U8]),
    (0x71, &[InnerVote]),
    (0x72, &[S]),
    (0x73, &[RecordChoice]),
    (0x74, &[Group168]),
    (0x75, &[U64]),
    (0x76, &[Group48, MapBytesGroup, MapTagGroup]),
    (0x79, &[OU64, OU64, OU64, OU64, OU64, OU64, OU64, OU8]),
    (0x81, &[U8]),
    (0x82, &[MapAddressU8]),
    (0x83, &[Tag4, S, S]),
    (0x86, &[OptionalVote]),
    (0x87, &[S]),
    (0x88, &[OS, OS]),
    (0x8a, &[S]),
    (0x8b, &[S]),
    (0x8c, &[TaggedPair]),
    (0x8d, &[MO]),
    (0x8e, &[OS]),
    (0x8f, &[MO]),
    (0x90, &[U8]),
    (0x91, &[WordChoice]),
    (0x92, &[U64, U8]),
    (0x94, &[WordChoice]),
    (0x95, &[OU64]),
    (0x96, &[R8]),
    (0x97, &[MO]),
    (0x98, &[OptionalReversePair]),
    (0x99, &[U8]),
    (0x9a, &[U8]),
    (0x9b, &[]),
];

/// Why a P value cannot be built.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VtgPError {
    /// Variant index 114 or above.
    UnknownVariant(u8),
    /// The variant has a field whose visitor is not mapped (including the
    /// dataful variant `0x4d`).
    Unmapped { variant: u8, field: usize },
    /// Wrong number of fields for the variant.
    FieldCount {
        variant: u8,
        expected: usize,
        got: usize,
    },
    /// A field (or an option's payload, or a map key or value) with the wrong
    /// number of bytes.
    FieldWidth {
        variant: u8,
        field: usize,
        expected: usize,
        got: usize,
    },
    /// A field (or a map key or value) given another shape than its kind's:
    /// an option kind needs [`PField::Optional`], a map kind [`PField::Map`]
    /// and the other kinds [`PField::Value`].
    FieldShape { variant: u8, field: usize },
    /// A `Some` payload equal to the bytes that encode `None`.
    NoneNiche { variant: u8, field: usize },
}

/// Value of one P field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PField {
    /// Validated, unreduced streams from the shared 0x43d10f0 visitor.
    Vote(VoteProjection),
    /// The inner ordinal and only the selected alternative's fields.
    Alternative(u8, Vec<PField>),
    /// One field per list in the order defined by [`PFieldKind::group`].
    Group(Vec<PField>),
    /// Contents of the byte string and logical vector elements. The
    /// seven padding bytes in each 16-byte entry have no projection.
    NamedPairs(Vec<u8>, Vec<(u64, u8)>),
    /// Native tree keys in traversal order.
    Dwords(Vec<[u8; 4]>),
    /// Vector elements in storage order.
    Words(Vec<[u8; 8]>),
    Addresses(Vec<[u8; 20]>),
    /// A fixed-width value or a byte string's contents.
    Value(Vec<u8>),
    /// A field of an option kind: `None`, or `Some` with its payload's bytes.
    Optional(Option<Vec<u8>>),
    /// A field of a map kind: its (key, value) entries, each of the kind
    /// [`PFieldKind::entry_kinds`] gives, in the order the map visitor hands
    /// them over (a ring from its head, a tree in order).
    Map(Vec<(PField, PField)>),
}

/// The raw vote-key streams can only be constructed from a checked key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VoteProjection(Node);

impl VoteProjection {
    pub fn new(key: &super::validator_vote_key::VoteKey<'_>) -> Option<Self> {
        super::validator_vote_key::collect(std::slice::from_ref(key)).map(Self)
    }

    // Hash once after all source records have been visited. An absent
    // child must not create an empty leaf in the destination.
    fn append(&self, node: &mut Node, index: usize) {
        fn write(node: &mut Node, index: usize, part: &Node) {
            match part {
                Node::Absent => (),
                Node::Leaf(bytes) => node.put(index, bytes),
                Node::Branch(children) => {
                    let group = node.sub(index, children.len());
                    for (child, value) in children.iter().enumerate() {
                        write(group, child, value);
                    }
                }
            }
        }
        write(node, index, &self.0);
    }
}

/// Why one value does not fit its kind.
enum Mismatch {
    Shape,
    Width { expected: usize, got: usize },
    NoneNiche,
}

fn check_width(kind: PFieldKind, bytes: &[u8]) -> Result<(), Mismatch> {
    match kind.width() {
        Some(expected) if bytes.len() != expected => Err(Mismatch::Width {
            expected,
            got: bytes.len(),
        }),
        _ => match kind {
            Tag2 if bytes[0] > 1 => Err(Mismatch::Shape),
            Tag3 if bytes[0] > 2 => Err(Mismatch::Shape),
            Tag4 if bytes[0] > 3 => Err(Mismatch::Shape),
            OptionalRecord if u32::from_le_bytes(bytes[..4].try_into().unwrap()) > 2 => {
                Err(Mismatch::Shape)
            }
            RecordChoice if u32::from_le_bytes(bytes[..4].try_into().unwrap()) > 3 => {
                Err(Mismatch::Shape)
            }
            TaggedPair if u32::from_le_bytes(bytes[..4].try_into().unwrap()) > 1 => {
                Err(Mismatch::Shape)
            }
            WordChoice if u64::from_le_bytes(bytes[..8].try_into().unwrap()) > 3 => {
                Err(Mismatch::Shape)
            }
            _ => Ok(()),
        },
    }
}

/// Checks a value, map entries included, against its (mapped) kind.
fn check(kind: PFieldKind, value: &PField) -> Result<(), Mismatch> {
    match (kind.entry_kinds(), kind.payload(), value) {
        (_, _, PField::Vote(_)) if kind == InnerVote => Ok(()),
        (_, _, PField::Alternative(tag, fields)) => {
            let arm = kind.alternative(*tag).ok_or(Mismatch::Shape)?;
            if arm.fields.len() != fields.len() {
                return Err(Mismatch::Shape);
            }
            arm.fields
                .iter()
                .zip(fields)
                .try_for_each(|((_, _, sub), field)| check(*sub, field))
        }
        (_, _, PField::Group(fields)) => {
            let specs = kind.group().ok_or(Mismatch::Shape)?;
            if specs.len() != fields.len() {
                return Err(Mismatch::Shape);
            }
            specs
                .iter()
                .zip(fields)
                .try_for_each(|((_, sub), field)| check(*sub, field))
        }
        (Some((key_kind, value_kind)), _, PField::Map(entries)) => {
            entries.iter().try_for_each(|(key, item)| {
                check(key_kind, key)?;
                check(value_kind, item)
            })
        }
        (None, Some(_), PField::Optional(None)) => Ok(()),
        (None, Some(payload), PField::Optional(Some(bytes))) => {
            if kind.none_payload() == Some(bytes.as_slice()) {
                Err(Mismatch::NoneNiche)
            } else {
                check_width(payload, bytes)
            }
        }
        (None, None, PField::Value(bytes))
            if kind == PFieldKind::Bytes || kind.width().is_some() =>
        {
            check_width(kind, bytes)
        }
        (_, _, PField::NamedPairs(..)) if kind == NamedPairs => Ok(()),
        (_, _, PField::Dwords(_)) if kind == Dwords => Ok(()),
        (_, _, PField::Words(_)) if kind == Words => Ok(()),
        (_, _, PField::Addresses(_)) if kind == Addresses => Ok(()),
        _ => Err(Mismatch::Shape),
    }
}

impl From<Vec<u8>> for PField {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Value(bytes)
    }
}

/// Appends the bytes of a value of a kind without options or entries to
// 0x4734a70 supplies four lists to 0x41ad9a0. The two zero-niche
// fields surround a dword-tagged word in the logical order.
fn put_record(node: &mut Node, child: usize, bytes: &[u8]) {
    let fields = node.sub(child, 4);
    for (index, offset) in [(0, 16), (1, 8), (2, 24)] {
        let value = &bytes[offset..offset + 8];
        let present = if index == 1 {
            bytes[..4] == 1u32.to_le_bytes()
        } else {
            value != [0; 8]
        };
        let option = fields.sub(index, 2);
        if present {
            option.put(0, value);
        }
        option.put(1, &u64::from(present).to_le_bytes());
    }
    fields.put(3, &bytes[32..40]);
}

/// `child`.
fn put_value(node: &mut Node, child: usize, kind: PFieldKind, bytes: &[u8]) {
    match kind {
        Tag2 | Tag3 | Tag4 => {
            node.sub(child, 1)
                .put(0, &u64::from(bytes[0]).to_le_bytes());
        }
        TaggedPair => {
            let pair = node.sub(child, 3);
            // The other four bytes of the first word are padding.
            let tag = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            if tag == 1 {
                pair.put(0, &bytes[8..16]);
                pair.put(1, &bytes[16..]);
            }
            pair.put(2, &u64::from(tag).to_le_bytes());
        }
        WordChoice => {
            let choice = node.sub(child, 2);
            if bytes[..8] == 3u64.to_le_bytes() {
                choice.put(0, &bytes[8..]);
            }
            choice.put(1, &bytes[..8]);
        }
        OptionalReversePair => {
            let option = node.sub(child, 2);
            let present = bytes[..8] != [0; 8];
            if present {
                let pair = option.sub(0, 2);
                pair.put(0, &bytes[8..]);
                pair.put(1, &bytes[..8]);
            }
            option.put(1, &u64::from(present).to_le_bytes());
        }
        OptionalRecord => {
            let option = node.sub(child, 2);
            let present = bytes[..4] != 2u32.to_le_bytes();
            if present {
                put_record(option, 0, bytes);
            }
            option.put(1, &u64::from(present).to_le_bytes());
        }
        RecordChoice => {
            let choice = node.sub(child, 3);
            let single = bytes[..4] == 3u32.to_le_bytes();
            if single {
                choice.put(1, &bytes[8..16]);
            } else {
                // 0x45a45a0 emits the trailing word before the record.
                let option = choice.sub(0, 3);
                let present = bytes[..4] != 2u32.to_le_bytes();
                if present {
                    option.put(0, &bytes[40..48]);
                    put_record(option, 1, bytes);
                }
                option.put(2, &u64::from(present).to_le_bytes());
            }
            choice.put(2, &u64::from(single).to_le_bytes());
        }
        PFieldKind::Tagged4 => {
            let tagged = node.sub(child, 2);
            tagged.put(0, bytes);
            tagged.put(1, &0u64.to_le_bytes());
        }
        PFieldKind::Bytes => {
            node.put(child, &count(bytes.len()));
            node.put(child, bytes);
        }
        _ => node.put(child, bytes),
    }
}

fn put_sequence<const N: usize>(node: &mut Node, child: usize, values: &[[u8; N]]) {
    let seq = node.sub(child, 2);
    for item in values {
        seq.put(0, item);
    }
    seq.put(1, &count(values.len()));
}

/// Appends a value checked by [`check`] to `child`.
fn put_field(node: &mut Node, child: usize, kind: PFieldKind, value: &PField) {
    match (kind.entry_kinds(), kind.payload(), value) {
        (_, _, PField::Vote(value)) => value.append(node, child),
        (_, _, PField::Alternative(tag, fields)) => {
            let arm = kind.alternative(*tag).unwrap();
            let choice = node.sub(child, arm.discriminant + 1);
            for ((index, _, sub), field) in arm.fields.iter().zip(fields) {
                put_field(choice, *index, *sub, field);
            }
            choice.put(arm.discriminant, &u64::from(*tag).to_le_bytes());
        }
        (_, _, PField::Group(fields)) => {
            let group = node.sub(child, fields.len());
            for (i, ((_, sub), field)) in kind.group().unwrap().iter().zip(fields).enumerate() {
                put_field(group, i, *sub, field);
            }
        }
        (Some((key_kind, value_kind)), _, PField::Map(entries)) => {
            // Map visitor -> 0x41adc70: every key into child 0, every value
            // into child 1, then LE64(count) into child 2.
            let branch = node.sub(child, 3);
            for (key, _) in entries {
                put_field(branch, 0, key_kind, key);
            }
            for (_, item) in entries {
                put_field(branch, 1, value_kind, item);
            }
            branch.put(2, &count(entries.len()));
        }
        (None, Some(payload), PField::Optional(option)) => {
            // Option visitor -> 0x41ae280: [payload] or [] into child 0, then
            // the discriminant qword into child 1.
            let branch = node.sub(child, 2);
            if let Some(bytes) = option {
                put_value(branch, 0, payload, bytes);
            }
            branch.put(1, &u64::from(option.is_some()).to_le_bytes());
        }
        (_, _, PField::NamedPairs(name, pairs)) => {
            let named = node.sub(child, 2);
            put_value(named, 0, PFieldKind::Bytes, name);
            let seq = named.sub(1, 2);
            for (word, byte) in pairs {
                let pair = seq.sub(0, 2);
                pair.put(0, &word.to_le_bytes());
                pair.put(1, &[*byte]);
            }
            seq.put(1, &count(pairs.len()));
        }
        (_, _, PField::Dwords(items)) => put_sequence(node, child, items),
        (_, _, PField::Words(items)) => put_sequence(node, child, items),
        (_, _, PField::Addresses(items)) => put_sequence(node, child, items),
        (None, None, PField::Value(bytes)) => put_value(node, child, kind, bytes),
        _ => unreachable!("field shapes are checked by VtgP::new"),
    }
}

/// One P value of a mapped variant: the variant index and each field's value,
/// in the variant's field order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VtgP {
    variant: u8,
    fields: Vec<PField>,
}

impl VtgP {
    pub fn new(variant: u8, fields: Vec<PField>) -> Result<Self, VtgPError> {
        let (_, kinds) = P_VARIANTS
            .get(usize::from(variant))
            .ok_or(VtgPError::UnknownVariant(variant))?;
        if let Some(field) = kinds.iter().position(|kind| !kind.is_mapped()) {
            return Err(VtgPError::Unmapped { variant, field });
        }
        if kinds.len() != fields.len() {
            return Err(VtgPError::FieldCount {
                variant,
                expected: kinds.len(),
                got: fields.len(),
            });
        }
        for (field, (kind, value)) in kinds.iter().zip(&fields).enumerate() {
            check(*kind, value).map_err(|mismatch| match mismatch {
                Mismatch::Shape => VtgPError::FieldShape { variant, field },
                Mismatch::NoneNiche => VtgPError::NoneNiche { variant, field },
                Mismatch::Width { expected, got } => VtgPError::FieldWidth {
                    variant,
                    field,
                    expected,
                    got,
                },
            })?;
        }
        Ok(Self { variant, fields })
    }

    pub fn variant(&self) -> u8 {
        self.variant
    }

    pub fn fields(&self) -> &[PField] {
        &self.fields
    }

    /// Visit into a P branch (`0x4719570` and its item-list helper): each
    /// field into its own child, then LE64(variant) into child 155.
    fn visit(&self, node: &mut Node) {
        let (first, kinds) = P_VARIANTS[usize::from(self.variant)];
        for (index, (kind, value)) in kinds.iter().zip(&self.fields).enumerate() {
            put_field(node, usize::from(first) + index, *kind, value);
        }
        node.put(P_DISCRIMINANT_CHILD, &u64::from(self.variant).to_le_bytes());
    }
}

/// Reduce records with a fixed field per list. Slot 41 reuses the
/// field visitors from P, with a separate branch for each action.
/// A missing allocation or invalid field discards the entire branch.
pub fn reduce_field_lists<const N: usize>(
    kinds: [PFieldKind; N],
    rows: impl IntoIterator<Item = [Option<PField>; N]>,
) -> Option<ReductionNode> {
    let mut branch = Node::branch(N);
    for row in rows {
        for (index, (kind, field)) in kinds.into_iter().zip(row).enumerate() {
            let value = field?;
            check(kind, &value).ok()?;
            put_field(&mut branch, index, kind, &value);
        }
    }
    branch.reduce()
}

/// Subtree of P values visited in order into one P branch.
pub fn reduce_p_values(values: &[VtgP]) -> ReductionNode {
    let mut node = Node::branch(P_CHILDREN);
    for value in values {
        value.visit(&mut node);
    }
    node.reduce().expect("P node is always created")
}

/// 0x40-byte value of a record's `+0xf0` map, visited by `0x534b640`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VtgEntryValue {
    /// Set at `+0x00` (`0x4da3220`): 32-byte keys, zero-sized values.
    pub first: Vec<[u8; 32]>,
    /// Set at `+0x20` (`0x4da1f60`): 20-byte keys, zero-sized values.
    pub second: Vec<[u8; 20]>,
}

/// One 0x110-byte record of the `vtg` records map.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VtgRecord {
    /// `+0x00`: `Option<P>` (`0x532e630`). `None` writes LE64(1) into child 1
    /// of the record's child 0; `Some` visits P into child 0 and writes LE64(0)
    /// into child 1.
    pub candidate: Option<VtgP>,
    /// `+0xf0`: map from P to [`VtgEntryValue`], in visit order.
    pub entries: Vec<(VtgP, VtgEntryValue)>,
}

/// Fields of the slot 32 tracker in the order `0x57c0c70` visits them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VtgTrackerRootInput {
    /// `+0x00`: name string.
    pub name: Vec<u8>,
    /// `+0x18`: records in the order `0x4da1ba0` hands them over (ring or tree
    /// arm, see [`super::signature_tracker::NativeMap`]).
    pub records: Vec<VtgRecord>,
}

/// One set: keys into child 0; the zero-sized values create child 1 at the
/// first element and append nothing (`0x1419df0`, `0x4d3f7f0`); count into
/// child 2.
fn zero_sized_set<const N: usize>(node: &mut Node, keys: &[[u8; N]]) {
    for key in keys {
        node.put(0, key);
    }
    for _ in keys {
        node.put(1, &[]);
    }
    node.put(2, &count(keys.len()));
}

fn entry_value(node: &mut Node, value: &VtgEntryValue) {
    zero_sized_set(node.sub(0, 3), &value.first);
    zero_sized_set(node.sub(1, 3), &value.second);
}

/// Subtree of one map value as `0x534b640` builds it in a two-child branch.
pub fn reduce_entry_value(value: &VtgEntryValue) -> ReductionNode {
    let mut node = Node::branch(2);
    entry_value(&mut node, value);
    node.reduce().expect("value node is always created")
}

/// Build the three-child slot 32 node and reduce it to rows.
pub fn reduce_vtg_tracker(input: &VtgTrackerRootInput) -> ReductionNode {
    let mut root = Node::branch(3);
    root.put(0, &count(input.name.len()));
    root.put(0, &input.name);
    root.sub(1, 0);
    let records = root.sub(2, 3);
    // Zero-sized keys: the first key creates the leaf, no key appends bytes.
    for _ in &input.records {
        records.put(0, &[]);
    }
    for record in &input.records {
        let node = records.sub(1, 2);
        let option = node.sub(0, 2);
        match &record.candidate {
            None => option.put(1, &1u64.to_le_bytes()),
            Some(value) => {
                value.visit(option.sub(0, P_CHILDREN));
                option.put(1, &0u64.to_le_bytes());
            }
        }
        // The runner visits every key, then every value, then the count.
        let map = node.sub(1, 3);
        for (key, _) in &record.entries {
            key.visit(map.sub(0, P_CHILDREN));
        }
        for (_, value) in &record.entries {
            entry_value(map.sub(1, 2), value);
        }
        map.put(2, &count(record.entries.len()));
    }
    records.put(2, &count(input.records.len()));
    root.reduce().expect("tracker node is always created")
}

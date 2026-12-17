#![forbid(unsafe_code)]
//! RE-008 node #115 register_active_validator (0x4225b80..0x4225c74) reconstruction candidates.
//! Independently authored, MIT. candidate_x_result_map is the byte match; see README.md.
use std::collections::{btree_map, BTreeMap, VecDeque};

pub type Address = [u8; 20];

#[derive(Default, Clone, Copy)]
pub struct Stake {
    pub a: u64,
    pub b: u64,
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum VacantEntry<'a, K, V> {
    Small { deque: &'a mut VecDeque<(K, V)>, idx: usize, key: K },
    Large(btree_map::VacantEntry<'a, K, V>),
}

pub enum OccupiedEntry<'a, K, V> {
    Small { deque: &'a mut VecDeque<(K, V)>, idx: usize },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

const SMALL_MAX: usize = 32;

impl<K: Ord + Copy, V> L1Map<K, V> {
    #[inline(never)]
    fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        if let L1Map::Small(d) = self {
            if d.len() >= SMALL_MAX {
                let tree: BTreeMap<K, V> = core::mem::take(d).into_iter().collect();
                *self = L1Map::Large(tree);
            }
        }
        match self {
            L1Map::Small(d) => match d.binary_search_by(|(k, _)| k.cmp(&key)) {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { deque: d, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { deque: d, idx, key }),
            },
            L1Map::Large(t) => match t.entry(key) {
                btree_map::Entry::Occupied(o) => Entry::Occupied(OccupiedEntry::Large(o)),
                btree_map::Entry::Vacant(v) => Entry::Vacant(VacantEntry::Large(v)),
            },
        }
    }
}

impl<'a> VacantEntry<'a, Address, Stake> {
    #[inline]
    fn insert_entry(self, value: Stake) -> OccupiedEntry<'a, Address, Stake> {
        match self {
            VacantEntry::Small { deque, idx, key } => {
                deque_insert(deque, idx, (key, value));
                OccupiedEntry::Small { deque, idx }
            }
            VacantEntry::Large(e) => OccupiedEntry::Large(btree_insert_entry(e, value)),
        }
    }
    #[inline]
    fn insert(self, value: Stake) -> &'a mut Stake {
        self.insert_entry(value).into_mut()
    }
}

impl<'a> OccupiedEntry<'a, Address, Stake> {
    #[inline]
    fn into_mut(self) -> &'a mut Stake {
        match self {
            OccupiedEntry::Small { deque, idx } => &mut deque.get_mut(idx).expect("Out of bounds access").1,
            OccupiedEntry::Large(o) => o.into_mut(),
        }
    }
}

#[repr(C)]
pub struct ValidatorSet {
    pub header: [u64; 2],
    pub validators: L1Map<Address, Stake>,
}

#[inline(never)]
pub fn candidate_a_nested(set: &mut ValidatorSet, validator: Address) -> Result<(), ExchangeError> {
    match set.validators.entry(validator) {
        Entry::Occupied(_) => Err(ExchangeError::ValidatorAlreadyRegistered),
        Entry::Vacant(v) => {
            v.insert(Stake::default());
            Ok(())
        }
    }
}

#[inline(never)]
pub fn candidate_b_split_into_mut(set: &mut ValidatorSet, validator: Address) -> Result<(), ExchangeError> {
    match set.validators.entry(validator) {
        Entry::Occupied(_) => Err(ExchangeError::ValidatorAlreadyRegistered),
        Entry::Vacant(VacantEntry::Small { deque, idx, key }) => {
            deque_insert(deque, idx, (key, Stake::default()));
            OccupiedEntry::Small { deque, idx }.into_mut();
            Ok(())
        }
        Entry::Vacant(VacantEntry::Large(e)) => {
            OccupiedEntry::Large(btree_insert_entry(e, Stake::default())).into_mut();
            Ok(())
        }
    }
}

#[inline(never)]
pub fn candidate_g_merged_into_mut(set: &mut ValidatorSet, validator: Address) -> Result<(), ExchangeError> {
    let occupied = match set.validators.entry(validator) {
        Entry::Occupied(_) => None,
        Entry::Vacant(VacantEntry::Small { deque, idx, key }) => {
            deque_insert(deque, idx, (key, Stake::default()));
            Some(OccupiedEntry::Small { deque, idx })
        }
        Entry::Vacant(VacantEntry::Large(e)) => Some(OccupiedEntry::Large(btree_insert_entry(e, Stake::default()))),
    };
    match occupied {
        None => Err(ExchangeError::ValidatorAlreadyRegistered),
        Some(o) => {
            o.into_mut();
            Ok(())
        }
    }
}

/// Byte-identical to 0x4225b80..0x4225c74 with relocation fields masked: the occupied arm yields the
/// error as a value, both vacant arms yield Ok(OccupiedEntry), and one Result::map applies
/// into_mut to the merged entry.
#[inline(never)]
pub fn candidate_x_result_map(set: &mut ValidatorSet, validator: Address) -> Result<(), ExchangeError> {
    match set.validators.entry(validator) {
        Entry::Occupied(_) => Err(ExchangeError::ValidatorAlreadyRegistered),
        Entry::Vacant(VacantEntry::Small { deque, idx, key }) => {
            deque_insert(deque, idx, (key, Stake::default()));
            Ok(OccupiedEntry::Small { deque, idx })
        }
        Entry::Vacant(VacantEntry::Large(e)) => Ok(OccupiedEntry::Large(btree_insert_entry(e, Stake::default()))),
    }
    .map(|o| {
        o.into_mut();
    })
}

#[inline(never)]
pub fn insert_stake(set: &mut ValidatorSet, validator: Address, stake: Stake) {
    if let Entry::Vacant(v) = set.validators.entry(validator) {
        v.insert(stake);
    }
}

mod ops {
    use super::*;

#[inline(never)]
pub(crate) fn deque_insert(deque: &mut VecDeque<(Address, Stake)>, idx: usize, value: (Address, Stake)) {
    deque.insert(idx, value)
}

#[inline(never)]
pub(crate) fn btree_insert_entry<'a>(mut e: btree_map::VacantEntry<'a, Address, Stake>, value: Stake) -> btree_map::OccupiedEntry<'a, Address, Stake> {
    core::hint::black_box(&mut e);
    e.insert_entry(value)
}
}
use ops::{btree_insert_entry, deque_insert};

pub enum ExchangeError {
    Payload(u64, u64, u64),
    V1(u16),
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V30,
    V31,
    V32,
    V33,
    V34,
    V35,
    V36,
    V37,
    V38,
    V39,
    V40,
    V41,
    V42,
    V43,
    V44,
    V45,
    V46,
    V47,
    V48,
    V49,
    V50,
    V51,
    V52,
    V53,
    V54,
    V55,
    V56,
    V57,
    V58,
    V59,
    V60,
    V61,
    V62,
    V63,
    V64,
    V65,
    V66,
    V67,
    V68,
    V69,
    V70,
    V71,
    V72,
    V73,
    V74,
    V75,
    V76,
    V77,
    V78,
    V79,
    V80,
    V81,
    V82,
    V83,
    V84,
    V85,
    V86,
    V87,
    V88,
    V89,
    V90,
    V91,
    V92,
    V93,
    V94,
    V95,
    V96,
    V97,
    V98,
    V99,
    V100,
    V101,
    V102,
    V103,
    V104,
    V105,
    V106,
    V107,
    V108,
    V109,
    V110,
    V111,
    V112,
    V113,
    V114,
    V115,
    V116,
    V117,
    V118,
    V119,
    V120,
    V121,
    V122,
    V123,
    V124,
    V125,
    V126,
    V127,
    V128,
    V129,
    V130,
    V131,
    V132,
    V133,
    V134,
    V135,
    V136,
    V137,
    V138,
    V139,
    V140,
    V141,
    V142,
    V143,
    V144,
    V145,
    V146,
    V147,
    V148,
    V149,
    V150,
    ValidatorAlreadyRegistered,
    V152,
    V153,
    V154,
    V155,
    V156,
    V157,
    V158,
    V159,
    V160,
    V161,
    V162,
    V163,
    V164,
    V165,
    V166,
    V167,
    V168,
    V169,
    V170,
    V171,
    V172,
    V173,
    V174,
    V175,
    V176,
    V177,
    V178,
    V179,
    V180,
    V181,
    V182,
    V183,
    V184,
    V185,
    V186,
    V187,
    V188,
    V189,
    V190,
    V191,
    V192,
    V193,
    V194,
    V195,
    V196,
    V197,
    V198,
    V199,
    V200,
    V201,
    V202,
    V203,
    V204,
    V205,
    V206,
    V207,
    V208,
    V209,
    V210,
    V211,
    V212,
    V213,
    V214,
    V215,
    V216,
    V217,
    V218,
    V219,
    V220,
    V221,
    V222,
    V223,
    V224,
    V225,
    V226,
    V227,
    V228,
    V229,
    V230,
    V231,
    V232,
    V233,
    V234,
    V235,
    V236,
    V237,
    V238,
    V239,
    V240,
    V241,
    V242,
    V243,
    V244,
    V245,
    V246,
    V247,
    V248,
    V249,
    V250,
    V251,
    V252,
    V253,
    V254,
    V255,
    V256,
    V257,
    V258,
    V259,
    V260,
    V261,
    V262,
    V263,
    V264,
    V265,
    V266,
    V267,
    V268,
    V269,
    V270,
    V271,
    V272,
    V273,
    V274,
    V275,
    V276,
    V277,
    V278,
    V279,
    V280,
    V281,
    V282,
    V283,
    V284,
    V285,
    V286,
    V287,
    V288,
    V289,
    V290,
    V291,
    V292,
    V293,
    V294,
    V295,
    V296,
    V297,
    V298,
    V299,
    V300,
    V301,
    V302,
    V303,
    V304,
    V305,
    V306,
    V307,
    V308,
    V309,
    V310,
    V311,
    V312,
    V313,
    V314,
    V315,
    V316,
    V317,
    V318,
    V319,
    V320,
    V321,
    V322,
    V323,
    V324,
    V325,
    V326,
    V327,
    V328,
    V329,
    V330,
    V331,
    V332,
    V333,
    V334,
    V335,
    V336,
    V337,
    V338,
    V339,
    V340,
    V341,
    V342,
    V343,
    V344,
    V345,
    V346,
    V347,
    V348,
    V349,
    V350,
    V351,
    V352,
    V353,
    V354,
    V355,
    V356,
    V357,
    V358,
    V359,
    V360,
    V361,
    V362,
    V363,
    V364,
    V365,
    V366,
    V367,
    V368,
    V369,
    V370,
    V371,
    V372,
    V373,
    V374,
    V375,
    V376,
    V377,
    V378,
    V379,
    V380,
    V381,
    V382,
    V383,
    V384,
    V385,
    V386,
    V387,
    V388,
    V389,
    V390,
    V391,
    V392,
    V393,
    V394,
    V395,
    V396,
    V397,
    V398,
    V399,
    V400,
    V401,
    V402,
    V403,
    V404,
    V405,
    V406,
    V407,
    V408,
    V409,
    V410,
    V411,
    V412,
    V413,
    V414,
    V415,
    V416,
    V417,
}

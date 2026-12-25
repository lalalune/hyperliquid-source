use std::collections::{BTreeMap, VecDeque};
use std::sync::LazyLock;

#[repr(C)]
pub struct Table {
    pub label: String,
    pub(crate) rows: SmallMap<Tier>,
    pub extra: u64,
}

pub enum Tables {
    Flat(VecDeque<(u32, Table)>),
    Tree(BTreeMap<u32, Table>),
}

static DEFAULTS: LazyLock<[SmallMap<Tier>; 256]> = LazyLock::new(|| {
    std::array::from_fn(|id| {
        let mut rows = VecDeque::new();
        if id != 0 {
            rows.push_back((
                0,
                Tier {
                    words: [0; 3],
                    max_leverage: id as u32,
                },
            ));
        }
        SmallMap::Deque(rows)
    })
});

#[repr(C)]
pub struct Tiers<'a> {
    pub label: &'a str,
    pub(crate) by_ntl: &'a SmallMap<Tier>,
    pub extra: u64,
}

impl Tables {
    #[inline(always)]
    fn find(&self, id: &u32) -> Option<&Table> {
        match self {
            Self::Tree(map) => map.get(id),
            Self::Flat(rows) => rows
                .get(rows.binary_search_by(|row| row.0.cmp(id)).ok()?)
                .map(|pair| &pair.1),
        }
    }
}

fn preset(extra: u64, id: u8) -> Tiers<'static> {
    Tiers {
        extra,
        label: "",
        by_ntl: &DEFAULTS[id as usize],
    }
}

fn view(table: &Table) -> Tiers<'_> {
    Tiers {
        by_ntl: &table.rows,
        extra: table.extra,
        label: &table.label,
    }
}

#[inline(never)]
pub fn tiers(meta: &PerpMeta, table: u32) -> Tiers<'_> {
    if table < 50 {
        preset(meta.extra, table as u8)
    } else {
        view(meta.custom.find(&table).unwrap())
    }
}

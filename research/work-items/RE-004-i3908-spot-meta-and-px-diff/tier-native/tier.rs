use std::collections::{BTreeMap, VecDeque};
#[repr(C)]
pub struct Meta {
    cap: usize,
    rows: *const [u32; 8],
    len: usize,
    pad: [usize; 7],
    pdi: usize,
    fixture: *const Rows,
}
pub enum Rows {
    Ring(VecDeque<(u64, [u64; 4])>),
    Tree(BTreeMap<u64, [u64; 4]>),
}
#[repr(C)]
pub struct Output<'a> {
    header: [usize; 2],
    tiers: &'a Rows,
    tail: usize,
}
unsafe extern "Rust" {
    fn special(owner: &[u8; 20]) -> bool;
    fn resolve(meta: &Meta, id: u32) -> Output<'_>;
}
#[unsafe(no_mangle)]
/// # Safety
/// Rows must cover len, and the resolver must return live storage.
pub unsafe fn tier(meta: &Meta, owner: &Option<[u8; 20]>, asset: usize, factor: u64) -> u64 {
    let scale = if owner.as_ref().is_some_and(|a| unsafe { special(a) }) {
        3
    } else {
        1
    };
    let i = asset % 10000;
    let row = (asset / 10000 == meta.pdi && i < meta.len)
        .then(|| unsafe { &*meta.rows.add(i) })
        .unwrap();
    let first = {
        let out = unsafe { resolve(meta, row[6]) };
        match out.tiers {
            Rows::Ring(rows) => rows.front().map(|r| &r.1),
            Rows::Tree(rows) => rows.first_key_value().map(|r| r.1),
        }
    };
    const TABLE: [(u8, u64); 3] = [
        (25, 30_000_000_000_000u64),
        (20, 5_000_000_000_000),
        (10, 2_000_000_000_000),
    ];
    let limit = first
        .map(|r| {
            let value = r[3] as u8;
            for (l, c) in TABLE {
                if value >= l {
                    return c;
                }
            }
            500_000_000_000
        })
        .unwrap_or(500_000_000_000);
    limit.saturating_mul(scale).saturating_mul(factor)
}
// The trailing fixture pointer is only used by the offline resolver.
impl Meta {
    pub fn fixture(rows: &[[u32; 8]], fixture: &Rows) -> Self {
        Self {
            cap: rows.len(),
            rows: rows.as_ptr(),
            len: rows.len(),
            pad: [0; 7],
            pdi: 4,
            fixture,
        }
    }
    /// # Safety
    /// Both fixture arguments must remain live.
    pub unsafe fn output(&self) -> Output<'_> {
        Output {
            header: [0; 2],
            tiers: unsafe { &*self.fixture },
            tail: 0,
        }
    }
}

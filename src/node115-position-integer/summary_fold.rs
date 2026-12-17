//! Account summaries at #115 0x2b9201f..0x2b9205a. Input order is
//! significant even on successful returns because saturation is per row.
use node115_margin_range::Ring;
use selection::MarkRow;
use tier_binding::Snapshot;

#[derive(Debug, PartialEq)]
pub enum Stop {
    Image,
    Bounds(usize, [u64; 4]),
    Product,
    Division,
    Tier(tier_binding::Stop),
    Empty,
    Scale,
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Offset,
    Signed,
    Unsigned,
    Borrow,
}

fn reserve(
    tiers: &Snapshot<'_>,
    key: u32,
    n: u64,
    report: &mut impl FnMut(Event),
) -> Result<u64, Stop> {
    let [cap, ptr, head, len] = tiers.descriptor(key).map_err(Stop::Tier)?;
    let (scale, offset) = if cap == 1 << 63 {
        if ptr == 0 {
            return Err(Stop::Empty);
        }
        let tree = tiers.trees.get(&(ptr, head)).ok_or(Stop::Image)?;
        let row = tree.last_inclusive(n).ok_or(Stop::Empty)?;
        (
            row.value[24],
            u64::from_le_bytes(row.value[16..24].try_into().unwrap()),
        )
    } else {
        if cap == 0 {
            return Err(Stop::Empty);
        }
        let slots = tiers
            .allocations
            .get(&ptr)
            .filter(|s| s.len() as u64 == cap)
            .ok_or(Stop::Image)?;
        let ring = Ring::new(slots, head as usize, len as usize).map_err(|_| Stop::Image)?;
        let row = ring.through(n).selected.ok_or(Stop::Empty)?;
        (row.divisor, row.offset)
    };
    margin_leaf_a::margin_leaf_a(n, scale, offset, || report(Event::Borrow))
        .map_err(|_| Stop::Scale)
}

pub type Position = (u64, [u8; 60]);

/// Replay the caller's three passes over a stable logical iterator.
/// Diagnostics are assumed to return. Image errors are host-side only.
pub fn summaries(
    start: i64,
    rows: impl Iterator<Item = Result<Position, Stop>> + Clone,
    marks: &[MarkRow],
    tiers: &Snapshot<'_>,
    mut report: impl FnMut(Event),
) -> Result<[[u64; 4]; 3], Stop> {
    let mut out = [[0; 4]; 3];
    for (pass, words) in out.iter_mut().enumerate() {
        *words = [start as u64, 0, 0, start as u64];
        for row in rows.clone() {
            let (key, p) = row?;
            let field = |i| u32::from_le_bytes(p[i..i + 4].try_into().unwrap());
            let signed = |i| i64::from_le_bytes(p[i..i + 8].try_into().unwrap());
            let tag = field(0);
            if pass != 0 && tag != 0 {
                continue;
            }
            let index = (key % 10_000) as usize;
            let mark = marks.get(index).ok_or(Stop::Bounds(index, *words))?;
            let price = i64::from_le_bytes(mark[32..40].try_into().unwrap());
            if price < 0 {
                return Err(Stop::Product);
            }
            let product = price.checked_mul(signed(16)).ok_or(Stop::Product)?;
            let n = product.unsigned_abs();
            let required = if pass == 2 {
                reserve(tiers, field(56), n, &mut report)?
            } else {
                n.checked_div(u64::from(field(4))).ok_or(Stop::Division)?
            };
            let (value, amount, offset) = if tag == 1 {
                let offset = signed(8);
                let adjusted = product.checked_add(offset).unwrap_or_else(|| {
                    report(Event::Offset);
                    product.saturating_add(offset)
                });
                (adjusted, adjusted.max(0) as u64, offset)
            } else {
                (product, required, 0)
            };
            for (i, x) in [value as u64, amount, n, offset as u64]
                .into_iter()
                .enumerate()
            {
                let old = words[i];
                words[i] = if i == 0 || i == 3 {
                    let a = old as i64;
                    let b = x as i64;
                    a.checked_add(b).unwrap_or_else(|| {
                        report(Event::Signed);
                        a.saturating_add(b)
                    }) as u64
                } else {
                    old.checked_add(x).unwrap_or_else(|| {
                        report(Event::Unsigned);
                        u64::MAX
                    })
                };
            }
        }
    }
    Ok(out)
}

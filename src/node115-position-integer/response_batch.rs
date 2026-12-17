//! Flat two-span position iterator at #115 0x2370ff0. Each input has
//! an eight-byte key, 60 bytes consumed by the producer and four ignored
//! bytes. Group and helper inputs are pre-resolved for this snapshot.
use asset::Assets;
use grouped::Grouped;
use selection::MarkRow;
use tier_binding::Snapshot;

pub type Input = [u8; 72];

pub enum View<'a> {
    Direct(&'a [MarkRow]),
    Grouped {
        groups: &'a [&'a [MarkRow]],
        /// Pure lookup of supplied results, not execution of native helpers.
        words: &'a dyn Fn(u64, &[u8; 60]) -> (i64, i64),
    },
}

#[derive(Debug, PartialEq)]
pub enum Stop {
    Direct(direct::Stop),
    Grouped(grouped::Stop),
}

/// Logical response vector. The allocator and padding are outside this
/// projection. Capacity counts native 144-byte records, not Rust objects.
pub struct Batch {
    pub capacity: usize,
    pub rows: Vec<Grouped>,
}

/// Assumes successful allocation and representable byte sizes. A producer
/// boundary stops the whole projection before any subsequent row.
pub fn collect(
    spans: [&[Input]; 2],
    view: View<'_>,
    assets: &Assets<'_>,
    tiers: &Snapshot<'_>,
) -> Result<Batch, Stop> {
    let mut batch = Batch {
        capacity: 0,
        rows: Vec::new(),
    };
    for row in spans.into_iter().flatten() {
        let key = u64::from_le_bytes(row[..8].try_into().unwrap());
        let position: &[u8; 60] = row[8..68].try_into().unwrap();
        if position[16..24] == [0; 8] {
            continue;
        }
        let result = match &view {
            View::Direct(marks) => direct::direct(position, key, marks, assets, tiers)
                .map_err(Stop::Direct)?
                .map(|response| Grouped {
                    response,
                    candidate: None,
                }),
            View::Grouped { groups, words } => {
                let (zero, helper) = words(key, position);
                grouped::grouped(position, key, groups, zero, helper, assets, tiers)
                    .map_err(Stop::Grouped)?
            }
        };
        if let Some(response) = result {
            if batch.rows.len() == batch.capacity {
                batch.capacity = (batch.capacity * 2).max(4);
            }
            batch.rows.push(response);
        }
    }
    Ok(batch)
}

//! Position producer #115 0x2c7fd80, grouped path only.
//! Each instance belongs to one address and one stable state snapshot.
use l1_map::{Entry, L1Map};

pub struct Cache {
    address: [u8; 20],
    values: L1Map<u64, i64>,
}

impl Cache {
    pub fn new(address: [u8; 20]) -> Self {
        Self {
            address,
            values: L1Map::new(),
        }
    }

    /// Valid sorted unique rows from the same in-progress collection.
    pub fn resume(address: [u8; 20], values: L1Map<u64, i64>) -> Self {
        Self { address, values }
    }

    pub fn values(&self) -> &L1Map<u64, i64> {
        &self.values
    }

    /// Resolve before group bounds. None skips the entire producer.
    /// The miss callback stands for 0x2c65980 with ECX=1. A local
    /// callback stop leaves any entry-time storage conversion in place.
    pub fn word<E>(
        &mut self,
        asset: u64,
        position: &[u8; 60],
        miss: impl FnOnce([u8; 20], u64, bool) -> Result<i64, E>,
    ) -> Result<Option<i64>, E> {
        if position[16..24] == [0; 8] {
            return Ok(None);
        }
        if position[..4] != [0; 4] {
            return Ok(Some(0));
        }
        let group = asset / 10_000;
        let value = match self.values.entry(group) {
            Entry::Occupied(row) => row.into_mut(),
            Entry::Vacant(row) => row.insert(miss(self.address, group, true)?),
        };
        Ok(Some(*value))
    }
}

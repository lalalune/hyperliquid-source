//! node #115 storage: key of a table prefix followed by an empty suffix (0x57c4620).
//! MIT. Built by build.sh; nothing here is executed by the evidence.

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;

pub struct Table {
    pub prefix: Vec<u8>,
}

impl Table {
    /// The prefix and an empty key part, concatenated into a fresh buffer.
    #[inline(never)]
    pub fn prefix_key(&self) -> Vec<u8> {
        [self.prefix.clone(), Vec::new()].concat()
    }
}

#[cfg(not(test))]
fn main() {
    let f: fn(&Table) -> Vec<u8> = black_box(Table::prefix_key);
    let t = black_box(Table { prefix: b"Ea".to_vec() });
    black_box(f(&t));
}

#[cfg(test)]
mod tests {
    #[test]
    fn prefix_only() {
        let t = super::Table { prefix: b"Ea".to_vec() };
        assert_eq!(t.prefix_key(), b"Ea");
    }
}

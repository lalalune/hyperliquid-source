//! Borrowed 32-byte rows with an out-of-line lookup. Object generation only.
use std::collections::BTreeMap;

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

type Key = [u8; 32];
type Record = [u64; 8];
pub struct Table(BTreeMap<Key, Record>, BTreeMap<Key, Record>);

impl Table {
    // This stand-in provides the by-value key and nullable pointer result.
    // No claim is made about the application's lookup algorithm.
    #[inline(never)]
    fn lookup(&self, k: Key) -> Option<&Record> {
        self.0.get(&k).or_else(|| self.1.get(&k))
    }

    #[no_mangle]
    pub fn select<'a>(&self, rows: &'a [Key]) -> Vec<&'a Key> {
        #[cfg(direct_filter)]
        return rows.iter().filter(|x| self.lookup(**x).is_none()).collect();
        #[cfg(not(direct_filter))]
        {
            let mut i = rows.iter();
            #[cfg(use_find)]
            return std::iter::from_fn(move || i.find(|x| self.lookup(**x).is_none())).collect();
            #[cfg(not(use_find))]
            std::iter::from_fn(move || loop {
                let x = i.next()?;
                if self.lookup(*x).is_none() {
                    return Some(x);
                }
            })
            .collect()
        }
    }
}

// Keep a second consumer of the same Vec layout in the codegen unit.
// This keeps the unwind entry's alignment padding identical to the node.
#[no_mangle]
pub fn all_refs(rows: &[Key]) -> Vec<&Key> {
    rows.iter().collect()
}

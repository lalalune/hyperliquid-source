//! Clean-room model of two per-user flag writers of a perp dex at node #115 0x448d1f0 and 0x448d3b0 (MIT).
//! Type, field and function names are stand-ins; only the offsets, widths and control flow are evidenced.
#![forbid(unsafe_code)]
use node115_base::l1_map::L1Map;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The two value bytes. `Option<Flags>` stores `None` as 2 in the first byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Flags {
    pub first: bool,
    pub second: bool,
}

/// u16-tagged error. Ok(()) takes the next free tag, 0x1a2. The payload variants only give the type
/// out-of-line drop glue, as the target error has (its drop is called at 0x44e0810).
#[repr(u16)]
pub enum DexError {
    Message(String) = 0,
    Pair(String, String) = 2,
    Detailed(String, Vec<u64>, String) = 16,
    Boxed(Box<DexError>) = 0x100,
    Wide(String, String, String, String, u64, u64) = 0x101,
    NoEntry = 0x19d,
    NoTable = 0x19e,
    Last = 0x1a1,
}

/// 0x510-byte per-dex record. Only +0x378 and the table at +0x408 are read.
#[repr(C)]
pub struct PerpDex {
    _before: [u64; 111],
    pub deployer: Option<String>,
    _gap: [u64; 15],
    pub users: Option<L1Map<[u8; 20], Option<Flags>>>,
    _after: [u64; 29],
}

impl PerpDex {
    pub fn new(deployer: Option<String>, users: Option<L1Map<[u8; 20], Option<Flags>>>) -> Self {
        PerpDex { _before: [0; 111], deployer, _gap: [0; 15], users, _after: [0; 29] }
    }

    /// 0x448d1f0: set the first flag of a present user entry.
    #[inline(never)]
    pub fn set_first(&mut self, user: &[u8; 20], value: bool) -> Result<(), DexError> {
        if self.deployer.is_none() {
            return Err(DexError::NoTable);
        }
        let Some(users) = self.users.as_mut() else { return Err(DexError::NoTable) };
        let flags = users.get_mut(user).and_then(|f| f.as_mut()).ok_or(DexError::NoEntry)?;
        flags.first = value;
        Ok(())
    }

    /// 0x448d3b0: set the second flag of a present user entry.
    #[inline(never)]
    pub fn set_second(&mut self, user: &[u8; 20], value: bool) -> Result<(), DexError> {
        if self.deployer.is_none() {
            return Err(DexError::NoTable);
        }
        let Some(users) = self.users.as_mut() else { return Err(DexError::NoTable) };
        let flags = users.get_mut(user).and_then(|f| f.as_mut()).ok_or(DexError::NoEntry)?;
        flags.second = value;
        Ok(())
    }
}

fn main() {
    let a: fn(&mut PerpDex, &[u8; 20], bool) -> Result<(), DexError> = PerpDex::set_first;
    let b: fn(&mut PerpDex, &[u8; 20], bool) -> Result<(), DexError> = PerpDex::set_second;
    black_box((a, b));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(r: Result<(), DexError>) -> u16 {
        match r {
            Ok(()) => 0x1a2,
            Err(DexError::NoEntry) => 0x19d,
            Err(DexError::NoTable) => 0x19e,
            Err(_) => 0,
        }
    }

    fn table(n: u8, big: bool) -> L1Map<[u8; 20], Option<Flags>> {
        let mut m = L1Map::new();
        for i in 0..n {
            m.insert([i; 20], if i % 3 == 0 { None } else { Some(Flags::default()) });
        }
        if big {
            assert!(matches!(m, L1Map::Large(_)));
        } else {
            assert!(matches!(m, L1Map::Small(_)));
        }
        m
    }

    #[test]
    fn layout_matches_node() {
        assert_eq!(std::mem::size_of::<PerpDex>(), 0x510);
        assert_eq!(std::mem::offset_of!(PerpDex, deployer), 0x378);
        assert_eq!(std::mem::offset_of!(PerpDex, users), 0x408);
        assert_eq!(std::mem::size_of::<([u8; 20], Option<Flags>)>(), 22);
    }

    #[test]
    fn missing_deployer_or_table() {
        assert_eq!(tag(PerpDex::new(None, Some(table(4, false))).set_first(&[1; 20], true)), 0x19e);
        assert_eq!(tag(PerpDex::new(Some(String::new()), None).set_second(&[1; 20], true)), 0x19e);
    }

    #[test]
    fn both_storage_modes() {
        for (n, big) in [(10, false), (100, true)] {
            let mut d = PerpDex::new(Some(String::from("d")), Some(table(n, big)));
            assert_eq!(tag(d.set_first(&[1; 20], true)), 0x1a2);
            assert_eq!(tag(d.set_second(&[2; 20], true)), 0x1a2);
            assert_eq!(tag(d.set_first(&[3; 20], true)), 0x19d);
            assert_eq!(tag(d.set_second(&[200; 20], true)), 0x19d);
            let u = d.users.as_ref().unwrap();
            assert_eq!(u.get(&[1; 20]), Some(&Some(Flags { first: true, second: false })));
            assert_eq!(u.get(&[2; 20]), Some(&Some(Flags { first: false, second: true })));
            assert_eq!(u.get(&[3; 20]), Some(&None));
        }
    }
}

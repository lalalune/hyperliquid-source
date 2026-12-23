//! One stable sort whose key ranks members of a set of 20-byte addresses first, then a u64 descending, then the
//! address. The row and set types are stand-ins with the target layout (address at 0, u64 at 0x18).
use std::cmp::Reverse;
use std::collections::BTreeSet;

pub type Address = [u8; 20];

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Row {
    pub who: Address,
    pub amount: u64,
}

#[no_mangle]
pub fn rank(rows: &mut [Row], members: &BTreeSet<Address>) {
    rows.sort_by_key(|&Row { who, amount }| (!members.contains(&who), Reverse(amount), who));
}

/// Unrelated users of the same library modules. They only change how rustc merges this small crate into codegen
/// units (a build device, not a claim about the node).
#[cfg(companions)]
pub mod companions {
    use super::BTreeSet;
    macro_rules! unstable { ($($name:ident $n:literal),*) => { $(pub fn $name(v: &mut [[u64; $n]]) { v.sort_unstable() })* } }
    macro_rules! sets { ($($name:ident $n:literal),*) => { $(pub fn $name(v: &mut BTreeSet<[u16; $n]>, k: [u16; $n]) -> bool { v.insert(k) | v.remove(&k) })* } }
    pub fn stable(v: &mut [[u64; 1]]) { v.sort() }
    unstable!(unstable1 1, unstable2 2);
    #[cfg(third)]
    unstable!(unstable3 3);
    sets!(set1 1, set2 2, set3 3, set4 4);
}

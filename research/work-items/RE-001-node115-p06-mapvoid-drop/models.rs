models! {
    empty: Void, ();
    wide: Void, [u64;9];
    a1: u64,u64; a2: u64,u16; a3: u8,[u64;9]; a4: u8,(); a5: u32,u32; a6: u8,u8;
}
// Added for 0x3cf6c50: a second, never-inlined consumer of each B-tree makes rustc inline BTreeMap::drop into
// the Result<SmallMap<Void, ()>, serde_json::Error> drop, as in node 115 (without them it is 151 B, not 262 B).
#[no_mangle]
#[inline(never)]
pub fn consume_empty(m: BTreeMap<Void, ()>) -> Vec<(Void, ())> { m.into_iter().collect() }
#[no_mangle]
#[inline(never)]
pub fn consume_wide(m: BTreeMap<Void, [u64; 9]>) -> Vec<(Void, [u64; 9])> { m.into_iter().collect() }

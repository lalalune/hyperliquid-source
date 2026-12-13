//! Node #115 outcome conversion ABI probe. Only the five dispatch targets
//! are compared. The production exchange represents live fields directly.
#![forbid(unsafe_code)]
use std::collections::btree_map::{OccupiedEntry, VacantEntry};
use std::collections::BTreeMap;

pub type Address = [u8; 20];

#[repr(C)]
pub struct Owner<const GAP: usize> {
    pub prefix: [u8; 0x2a8],
    pub paused: bool,
    pub rest: [u8; GAP],
    pub affected: BTreeMap<Address, ()>,
}

#[repr(C)]
pub struct Input {
    pub tag: u8,
    pub address: Address,
}

#[repr(C, align(16))]
pub struct Reply {
    pub tag: [u8; 2],
    pub opaque: [u8; 110],
}

// Preserve the two bytes of the success tag even when the following
// payload is absent. Opaque fields are initialized only in the driver.
impl Reply {
    #[inline(always)]
    fn write(&mut self, tag: u16) -> &mut Self {
        let [low, high] = tag.to_le_bytes();
        self.tag[0] = low;
        self.tag[1] = high;
        self
    }
}

#[inline(never)]
pub fn insert(affected: &mut BTreeMap<Address, ()>, key: &mut Address) -> Option<()> {
    // Consume a scratch copy. Only the original input must be preserved.
    affected.insert(std::mem::take(key), ())
}

#[inline(never)]
pub fn record<'a, const GAP: usize>(
    out: &'a mut Reply,
    owner: &mut Owner<GAP>,
    who: &Input,
    status: u8,
) -> &'a mut Reply {
    if status == 0x25 {
        return out.write(0x1a2);
    }
    reject::<_, false>(owner, who);
    out.tag = 0x155_u16.to_le_bytes();
    out
}

#[inline(never)]
pub fn user<'a>(out: &'a mut Reply, owner: &mut Small, who: &Input, status: u8) -> &'a mut Reply {
    if status == 0x25 {
        return out.write(0x1a2);
    }
    reject::<_, true>(owner, who);
    out.tag = 0x155_u16.to_le_bytes();
    out
}

pub type Small = Owner<{ 0xb78 - 0x2a9 }>;
pub type Large = Owner<{ 0x16e8 - 0x2a9 }>;

// Keep both observed owner specializations in the same codegen unit.
pub static SMALL: for<'a> fn(&'a mut Reply, &mut Small, &Input, u8) -> &'a mut Reply = record;
pub static LARGE: for<'a> fn(&'a mut Reply, &mut Large, &Input, u8) -> &'a mut Reply = record;

// Keep the vacant insertion operation available as a separate function.
#[inline(never)]
pub fn occupy(entry: VacantEntry<'_, Address, ()>) -> OccupiedEntry<'_, Address, ()> {
    entry.insert_entry(())
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Preparation {
    pub tag: u32,
    pub data: [u8; 76],
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Operation {
    pub tag: u16,
    pub data: [u8; 110],
}

#[repr(C, align(16))]
pub struct Prepared {
    pub tag: [u8; 2],
    pub prefix: [u8; 6],
    pub body: Preparation,
    pub tail: [u8; 24],
}

#[repr(C, align(16))]
pub struct Executed {
    pub tag: [u8; 16],
    pub body: Operation,
}

#[inline(never)]
pub fn prepare<'a>(
    out: &'a mut Prepared,
    owner: &mut Small,
    who: &Input,
    rec: Preparation,
) -> &'a mut Prepared {
    if rec.tag == 3 {
        reject::<_, true>(owner, who);
        out.tag = 0x155_u16.to_le_bytes();
    } else {
        out.body = rec;
        [out.tag[0], out.tag[1]] = 0x1a2_u16.to_le_bytes();
    }
    out
}

#[inline(never)]
pub fn operate<'a>(
    out: &'a mut Executed,
    owner: &mut Small,
    who: &Input,
    rec: Operation,
) -> &'a mut Executed {
    if rec.tag == 0x1a3 {
        reject::<_, true>(owner, who);
        out.body.tag = 0x155;
        out.tag = 1_u128.to_le_bytes();
    } else {
        out.body = rec;
        out.tag.fill(0);
    }
    out
}

#[inline(always)]
fn reject<const GAP: usize, const INLINE_LOOKUP: bool>(owner: &mut Owner<GAP>, who: &Input) {
    owner.paused = true;
    diagnostic::report(4);
    let affected = &mut owner.affected;
    if who.tag == 1 {
        let user = who.address;
        if user != Address::default() {
            if INLINE_LOOKUP {
                affected.insert(user, ());
            } else {
                insert(affected, &mut { user });
            }
        }
    }
}

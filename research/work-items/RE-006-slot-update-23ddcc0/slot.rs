//! Static #115 order-ID update. Layout informed by RE-006-node115-orderbook-fde-rebuild.
#![forbid(unsafe_code)]

#[repr(C)]
pub struct Bucket {
    hash: u64,
    key: u64,
    value: usize,
}
#[repr(C)]
pub struct Core {
    entries: Vec<Bucket>,
    indices: [u64; 4],
}
#[repr(C)]
pub struct Book {
    oids: Core,
    pad: [u8; 0x48],
    slab: Vec<Slot>,
}
#[repr(C)]
pub struct Slot {
    tag: u32,
    pad: [u8; 0xe8 - 4],
    value: u64,
    rest: [u8; 0x20],
}
// Recovered call boundary only. Tests inject the lookup result through indices[0].
impl Core {
    #[inline(never)]
    pub fn find(&self, hash: u64, key: &u64) -> Option<usize> {
        #[cfg(not(test))]
        {
            std::hint::black_box((self, hash, key));
            std::hint::black_box(None)
        }
        #[cfg(test)]
        {
            assert_eq!(hash, key.wrapping_mul(0xf1357aea2e62a9c5).rotate_left(20));
            (self.indices[0] != u64::MAX).then_some(self.indices[0] as usize)
        }
    }
    #[inline]
    pub fn get(&self, key: &u64) -> Option<usize> {
        let i = self.index(key)?;
        Some(self.entries[i].value)
    }
    #[inline]
    fn index(&self, key: &u64) -> Option<usize> {
        match self.entries.len() {
            0 => None,
            1 => (*key == self.entries[0].key).then_some(0),
            _ => self.find(key.wrapping_mul(0xf1357aea2e62a9c5).rotate_left(20), key),
        }
    }
}
#[inline(never)]
pub fn update(b: &mut Book, oid: u64, value: u64) {
    if let Some(slot) = b.oids.get(&oid).and_then(|i| b.slab.get_mut(i)) {
        if slot.tag != 2 {
            slot.value = value;
        }
    }
}
fn main() {
    std::hint::black_box(update as fn(_, _, _));
}
const _: () = {
    assert!(std::mem::offset_of!(Book, slab) == 0x80);
    assert!(std::mem::size_of::<Bucket>() == 24);
    assert!(std::mem::size_of::<Slot>() == 0x110);
    assert!(std::mem::offset_of!(Slot, value) == 0xe8);
};

#[cfg(test)]
mod tests {
    use super::*;
    fn book() -> Book {
        let slot = Slot {
            tag: 0,
            pad: [0; 0xe8 - 4],
            value: 17,
            rest: [0; 0x20],
        };
        Book {
            oids: Core {
                entries: vec![],
                indices: [u64::MAX; 4],
            },
            pad: [0; 0x48],
            slab: vec![slot],
        }
    }
    fn bucket(key: u64, value: usize) -> Bucket {
        Bucket {
            hash: 0,
            key,
            value,
        }
    }
    #[test]
    fn empty_singleton_and_slot_guards() {
        let mut b = book();
        update(&mut b, 9, 0);
        assert_eq!(b.slab[0].value, 17);
        b.oids.entries.push(bucket(9, 1));
        update(&mut b, 9, 0);
        b.oids.entries[0].value = 0;
        update(&mut b, 10, 0);
        b.slab[0].tag = 2;
        update(&mut b, 9, 0);
        assert_eq!(b.slab[0].value, 17);
        b.slab[0].tag = 1;
        update(&mut b, 9, u64::MAX);
        assert_eq!(b.slab[0].value, u64::MAX);
    }
    #[test]
    fn hashed_miss_and_last_bucket() {
        let mut b = book();
        b.oids.entries = vec![bucket(1, 1), bucket(u64::MAX, 0)];
        update(&mut b, 7, 0);
        assert_eq!(b.slab[0].value, 17);
        b.oids.indices[0] = 1;
        update(&mut b, u64::MAX, 0);
        assert_eq!(b.slab[0].value, 0);
    }
    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn corrupt_bucket_index() {
        let mut b = book();
        b.oids.entries = vec![bucket(1, 0), bucket(2, 1)];
        b.oids.indices[0] = 2;
        update(&mut b, 2, 3);
    }
}

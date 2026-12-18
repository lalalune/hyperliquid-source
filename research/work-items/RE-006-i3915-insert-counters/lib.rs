#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use indexmap::IndexMap;
use l1_map::L1Map;
type User = [u8; 20];
#[repr(C)]
pub struct Counts<const PREFIX: usize> {
    prefix: [u8; PREFIX],
    users: IndexMap<User, [u64; 8]>,
    gap: [u8; 0xd0 - std::mem::size_of::<IndexMap<User, [u64; 8]>>()],
    bucket: Bucket,
}
#[repr(C)]
pub struct Bucket {
    selected: L1Map<User, u64>,
    other: [u64; 2],
    total: u64,
}
#[inline(always)]
fn bump(n: &mut u64) {
    *n = n.saturating_add(1)
}
#[inline(always)]
fn record<const N: usize>(user: User, code: u64, c: &mut Counts<N>) {
    bump(&mut c.users.entry(user).or_default()[4]);
    if code == 10 {
        let b = &mut c.bucket;
        bump(&mut b.total);
        bump(b.selected.entry(user).or_default());
    }
}
#[unsafe(no_mangle)]
pub fn high(user: User, code: u64, c: &mut Counts<0x14d8>) {
    record(user, code, c)
}
#[unsafe(no_mangle)]
pub fn low(user: User, code: u64, c: &mut Counts<0x968>) {
    record(user, code, c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn empty() -> Counts<0x968> {
        Counts {
            prefix: [0; 0x968],
            users: IndexMap::new(),
            gap: [0; 0xd0 - size_of::<IndexMap<User, [u64; 8]>>()],
            bucket: Bucket {
                selected: L1Map::default(),
                other: [0; 2],
                total: 0,
            },
        }
    }
    #[test]
    fn field_offsets() {
        assert_eq!(offset_of!(Counts<0x968>, users), 0x968);
        assert_eq!(offset_of!(Counts<0x14d8>, users), 0x14d8);
        assert_eq!(offset_of!(Counts<0x968>, bucket), 0xa38);
        assert_eq!(offset_of!(Counts<0x14d8>, bucket), 0x15a8);
        assert_eq!(offset_of!(Bucket, total), 0x30);
    }
    #[test]
    fn only_ten_updates_secondary() {
        let mut c = empty();
        let a = [0; 20];
        let mut b = a;
        b[19] = 1;
        for code in [0, 9, 11, u64::MAX] {
            low(a, code, &mut c);
        }
        assert_eq!(c.users[&a][4], 4);
        assert_eq!(c.bucket.total, 0);
        assert_eq!(c.bucket.selected.get(&a), None);
        low(b, 10, &mut c);
        low(b, 10, &mut c);
        assert_eq!(c.users[&a][4], 4);
        assert_eq!(c.users[&b][4], 2);
        assert_eq!(c.bucket.total, 2);
        assert_eq!(c.bucket.selected.get(&b), Some(&2));
    }
    #[test]
    fn all_three_saturate() {
        let mut c = empty();
        let a = [255; 20];
        c.users.insert(a, [u64::MAX - 1; 8]);
        c.bucket.total = u64::MAX - 1;
        *c.bucket.selected.entry(a).or_default() = u64::MAX - 1;
        for _ in 0..2 {
            low(a, 10, &mut c);
            assert_eq!(c.users[&a][4], u64::MAX);
            assert_eq!(c.users[&a][3], u64::MAX - 1);
            assert_eq!(c.bucket.total, u64::MAX);
            assert_eq!(c.bucket.selected.get(&a), Some(&u64::MAX));
        }
    }
}

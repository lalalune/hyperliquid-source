//! RE-006. Project the 40-byte rows selected by the two book callers.
use hl_i3908_b11_one::{spot_index, FastMap};
use std::collections::BTreeMap;
type User = [u8; 20];
#[repr(C)]
pub struct Slot {
    state: u32,
    gap: [u8; 172],
    a: u64,
    skip: [u8; 26],
    flag: bool,
    skip2: [u8; 13],
    b: u64,
    skip3: u64,
    c: u64,
    user: User,
}
#[repr(C)]
pub struct Book {
    index: FastMap<usize>,
    skip: [u8; 128 - std::mem::size_of::<FastMap<usize>>()],
    slots: Vec<Slot>,
}
#[repr(C)]
pub struct Context {
    gap: [u64; 34],
    x: u64,
}
#[repr(C)]
pub struct Row(u64, u64, u64, u64, bool);
#[repr(C)]
struct ByUser<'a>(&'a Book, User);
impl ByUser<'_> {
    #[inline(always)]
    fn get(&self, id: u64) -> Option<&Slot> {
        let book = self.0;
        let user = self.1;
        let i = *spot_index(&book.index, &id)?;
        let order = book.slots.get(i)?;
        if order.state == 2 || order.user != user {
            return None;
        }
        Some(order)
    }
}
#[no_mangle]
pub fn collect(out: &mut Vec<Row>, ids: BTreeMap<u64, ()>, book: &Book, user: User, ctx: &Context) {
    let rows = ByUser(book, user);
    let mut iter = ids.into_iter().filter_map(move |(id, _)| {
        let order = rows.get(id)?;
        let x = ctx.x;
        let flag = order.flag;
        let b = order.b;
        let a = order.a;
        let c = order.c;
        Some(Row(a, x, b, c, flag))
    });
    out.extend(&mut iter);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn observed_layout() {
        assert_eq!(size_of::<Slot>(), 0x110);
        assert_eq!(offset_of!(Slot, user), 0xf8);
        assert_eq!(offset_of!(Slot, a), 0xb0);
        assert_eq!(offset_of!(Slot, flag), 0xd2);
        assert_eq!(offset_of!(Slot, b), 0xe0);
        assert_eq!(offset_of!(Slot, c), 0xf0);
        assert_eq!(offset_of!(Book, slots), 0x80);
        assert_eq!(offset_of!(Context, x), 0x110);
        assert_eq!(size_of::<Row>(), 40);
    }

    #[test]
    fn selection_and_output_order() {
        let user = [17; 20];
        let mut other = user;
        other[19] ^= 1;
        let slot = |a, state, user| Slot {
            state,
            gap: [0; 172],
            a,
            skip: [0; 26],
            flag: a == 23,
            skip2: [0; 13],
            b: a + 1,
            skip3: 0,
            c: a + 2,
            user,
        };
        let book = Book {
            index: [(5, 0), (2, 1), (3, 2), (4, 3), (6, 4)]
                .into_iter()
                .collect(),
            skip: [0; 128 - size_of::<FastMap<usize>>()],
            slots: vec![
                slot(23, 1, user),
                slot(12, 0, user),
                slot(1, 2, user),
                slot(5, 0, other),
            ],
        };
        let ctx = Context {
            gap: [0; 34],
            x: 99,
        };
        let mut out = vec![Row(0, 0, 0, 0, false)];
        collect(&mut out, BTreeMap::new(), &book, user, &ctx);
        assert_eq!(out.len(), 1);
        let ids = [6, 5, 4, 3, 2, 1].into_iter().map(|id| (id, ())).collect();
        collect(&mut out, ids, &book, user, &ctx);
        assert!(matches!(
            out.as_slice(),
            [
                Row(0, 0, 0, 0, false),
                Row(12, 99, 13, 14, false),
                Row(23, 99, 24, 25, true)
            ]
        ));
    }
}

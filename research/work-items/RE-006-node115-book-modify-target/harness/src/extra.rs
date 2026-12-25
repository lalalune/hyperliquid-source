//! Build devices only: linked but not compared. Further users of the maps and lists, which move the split of the crate into
//! codegen units and keep some helpers functions of their own.
use crate::book::*;
use crate::links;
use std::collections::BTreeMap;
use std::hint::black_box;

/// Another user of the id lists.
pub mod lists {
    use super::*;
    #[inline(never)]
    pub fn both(a: Vec<Oid>, b: &[Oid]) -> Vec<Oid> { let mut c = a.clone(); c.extend_from_slice(b); c.retain(|x| x.0 != 5); for x in a { c.push(x); } c }
}
/// Another user of the ordered maps.
pub mod maps {
    use super::*;
    #[inline(never)]
    pub fn look(m: &mut L1Map<u64, Waiting<()>>, u: &mut L1Map<User, UserState<()>>, k: u64, w: &User) -> bool { u.get_mut(w).is_some() | u.get(w).is_some() | m.get(&k).is_some() | m.get_mut(&k).is_some() }
}
/// Users of the lookup: cancel an order after its child orders, and cancel the peer of an order.
pub mod cancel {
    use super::*;
    /// Placeholder for the function that removes one order. It can panic, as the real one can.
    #[inline(never)]
    pub fn remove<M>(book: &mut Book<M>, oid: u64, user: &User, why: u8) { if black_box(oid) == 99 { panic!() } black_box((book, oid, user, why)); }
    #[inline(never)]
    pub fn one<M>(book: &mut Book<M>, user: User, oid: u64, why: u8) -> Result<(), u8> {
        let Some((t, _)) = book.find(user, oid) else { return Err(0) };
        let children = &t.links.children;
        for c in children[..children.len()].to_vec() { let _ = one(book, user, c.0, why); }
        remove(book, oid, &user, why);
        Ok(())
    }
    #[inline(never)]
    pub fn peer<M>(book: &mut Book<M>, user: User, oid: u64, skip: &BTreeMap<u64, ()>) {
        let Some((t, _)) = book.find(user, oid) else { return };
        let Some(id) = t.links.peer else { return };
        if skip.contains_key(&id) { return; }
        links::detach(book, user, id);
        let _ = one(book, user, id, 11);
    }
}

pub fn keep<A: 'static, B: 'static>() {
    black_box(lists::both as fn(_, _) -> _); black_box(maps::look as fn(_, _, _, _) -> _);
    black_box(cancel::one::<A> as fn(_, _, _, _) -> _); black_box(cancel::one::<B> as fn(_, _, _, _) -> _);
    black_box(cancel::peer::<A> as fn(_, _, _, _)); black_box(cancel::peer::<B> as fn(_, _, _, _));
}

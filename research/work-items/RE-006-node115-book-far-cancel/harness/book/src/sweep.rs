use crate::book::*;

/// Cancel every order whose limit price is more than 1 % on the wrong side of a reference price.
pub fn far<M: Market>(book: &mut Book<M>, px: u64, ex: &Exchange, ev: &mut Events) {
    let mut out: Vec<(u64, User)> = Vec::new();
    for (user, state) in book.users.iter() {
        let user = *user;
        for oid in state.ids(&book.slab, true) {
            let Some(&i) = book.by_oid.get(&oid) else { continue };
            let Some(o) = book.slab.get(i) else { continue };
            let diff = o.limit_px as f64 / px as f64 - 1.0;
            let diff = if o.side == Side::B { -diff } else { diff };
            if diff > 0.01 { out.push((oid, user)); }
        }
    }
    for (oid, user) in out { let _ = book.cancel(user, oid, ex, ev, 8); }
}

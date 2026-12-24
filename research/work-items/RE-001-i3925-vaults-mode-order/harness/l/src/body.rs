pub use map::L1Map;
pub use parts::*;
use i3925mb::*;
use std::hint::black_box;
#[repr(C)]
pub struct Row { pub kind: u32, pub pad4: u32, pub words: [u64; 0xb0 / 8] }
#[inline(never)]
fn price(mode: Mode, c: &PxCtx) -> Px {
    boundary();
    black_box((mode as u8, c as *const _ as usize));
    black_box(Px::A(2))
}
#[inline(never)]
fn take(books: &mut Books, mut t: Taker) -> Result<Option<(Fill, Totals)>, Small> {
    boundary();
    black_box((&mut books.0, &mut t as *mut _ as usize));
    black_box(Ok(None))
}
fn counted<R>(ex: &mut State, f: impl FnOnce(&mut State) -> R) -> R {
    ex.context.depth.set(ex.context.depth.get().saturating_add(1));
    let r = f(ex);
    ex.context.depth.set(ex.context.depth.get().saturating_sub(1));
    r
}
#[inline(never)]
fn settle(ex: &mut State, mut user: User, asset: u64, mode: Mode, fill: (Fill, Totals), flag: bool) -> Result<(), Small> {
    let mut fill = std::mem::ManuallyDrop::new(fill);
    boundary();
    black_box((ex as *mut State as usize, &mut user, asset, mode as u8, &mut fill as *mut _ as usize, flag));
    black_box(Ok(()))
}
fn is_special(ex: &State, user: User) -> bool {
    ex.rows.get(&user).map_or(false, |r| r.kind == 1)
}
/// The caller passes one struct of references (0x20 bytes).
pub struct Order<'a> { pub user: &'a User, pub asset: &'a u64, pub mode: &'a Mode, pub limit: &'a Option<u64> }
fn run_order(o: Order, ex: &mut State) -> Result<(), L1Err> {
    run(*o.user, *o.asset, *o.mode, *o.limit, ex)
}
fn run(user: User, asset: u64, mode: Mode, limit: Option<u64>, ex: &mut State) -> Result<(), L1Err> {
    if limit == Some(0) {
        return Ok(());
    }
    let special = is_special(ex, user);
    let books = &mut ex.books;
    let matched = take(books, {
        let px = price(mode, &PxCtx { tables: &ex.tables, user: &user, asset: &asset });
        Taker { time: ex.context.time, user, asset, px, limit, special, tables: &ex.tables, other: &ex.other, zero: 0 }
    })?;
    let Some((fill, totals)) = matched else { return Err(L1Err::NoMatch) };
    let fill = (fill, totals);
    if fill.1.total == 0 {
        return Err(L1Err::NoMatch);
    }
    if settle(ex, user, asset, mode, fill, true).is_err() {
        return Err(L1Err::Match(Small::A12));
    }
    Ok(())
}
#[inline(never)]
fn place<F: FnOnce(&mut State) -> Result<(), L1Err>>(f: F, ex: &mut State) -> Result<(), L1Err> {
    counted(ex, f)
}
#[inline(never)]
pub fn other(user: &User, asset: &u64, mode: &Mode, limit: &Option<u64>, ex: &mut State) -> Result<(), L1Err> {
    let empty = Fill { first: None, words: [0; 0xa0 / 8], levels: L1Map::Small(Default::default()), wordsd0: [0; 0x38 / 8] };
    let two = Fill { first: None, words: [0; 0xa0 / 8], levels: L1Map::Small(Default::default()), wordsd0: [0; 0x38 / 8] };
    drop(black_box(two));
    let _ = settle(ex, User([black_box(1); 20]), black_box(1), black_box(Mode::M1), (empty, Totals { total: 1, notional: 1 }), black_box(false));
    for kv in black_box(std::collections::BTreeMap::<u64, [u64; 4]>::new()) {
        black_box(kv);
    }
    if let L1Map::Small(d) = &ex.rows {
        let _ = black_box(map::find(d, black_box(user)));
        let _ = black_box(map::find(d, &User([black_box(2); 20])));
    }
    place(|ex| run_order(Order { user, asset, mode, limit }, ex), ex)
}

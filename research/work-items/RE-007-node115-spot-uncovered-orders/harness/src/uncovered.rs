//! After a spot order was planned: if the user cannot pay for it any more, cancel the resting orders that spend the same token.
use crate::books::{lookup, Book, Sided};
use crate::order::{Side, SpotOrder};
use crate::state::{Class, State};
use meta::{SpotClearinghouse, SpotMeta, User};

fn add(a: u64, b: u64) -> u64 {
    let (sum, over) = a.overflowing_add(b);
    if over { a.saturating_add(b) } else { sum }
}

/// Token that the order spends, with its amount. `None` without a size or when the amount does not fit.
#[inline]
fn spent(meta: &SpotMeta, spot: usize, sell: bool, px: u64, sz: Option<u64>) -> Option<(usize, u64)> {
    let (token, wei) = meta.spent_token_and_wei(spot, !sell, px, sz?);
    Some((token, wei?))
}
/// The spent token, if the balance of the user does not cover the order.
#[inline]
fn uncovered(spot: &SpotClearinghouse, user: &User, order: &SpotOrder) -> Option<usize> {
    let (token, wei) = spent(&spot.meta, order.spot, order.side == Side::Sell, order.px, order.sz)?;
    if spot.covers(*user, token, wei) { None } else { Some(token) }
}

impl<const GAP: usize> State<GAP> {
    /// The class of the account and two switches of the chain decide whether the step applies.
    #[inline]
    fn applies_to(&self, user: &User) -> bool {
        let class = self.user_info(user).class;
        if class == Class::C4 && self.allow_c4 {
            return true;
        }
        if class != Class::C4 && self.allow_all {
            return true;
        }
        class < Class::C2
    }
    #[inline]
    fn uncovered_token(&self, user: User, order: &SpotOrder, reply: &Option<Vec<u64>>) -> Option<usize> {
        if !self.cancel_uncovered || reply.is_none() || order.limit != 2 || !matches!(order.tif, 1 | 2 | 3) {
            return None;
        }
        let token = uncovered(&self.spot, &user, order)?;
        let applies = self.applies_to(&user);
        Some(token).filter(|_| applies)
    }
    #[inline]
    fn note_cancels(&mut self, user: User, n: usize) {
        let row = self.users.entry(user).or_default();
        row.n_cancels = add(row.n_cancels, n as u64);
        row.last_cancel = self.time;
    }
    /// Cancels all orders of the user that spend the token.
    #[inline]
    fn cancel_spending(&mut self, user: User, token: usize) {
        let meta = &self.spot.meta;
        let books: Vec<(usize, &Book)> = if meta.has_clear_flag(token) {
            self.books.iter().filter(|b| meta.spot(b.pair).tokens.contains(&token)).map(|b| (b.pair, b)).collect()
        } else {
            meta.token(token).spots.iter().map(|&i| (i, &self.books[i])).collect()
        };
        let orders: Vec<(usize, u64)> = books
            .into_iter()
            .flat_map(|(spot, book)| {
                let sides = meta.spot(spot).tokens;
                Sided { it: lookup(book, user).into_iter().flatten(), sides, v: token, x: spot }
            })
            .collect();
        self.note_cancels(user, orders.len());
        for (spot, oid) in orders {
            match self.cancel_spot(spot, oid, user, 0x27) {
                Ok(()) => {}
                Err(e) => drop(e),
            }
        }
    }
}

#[inline(never)]
pub fn cancel_uncovered<const GAP: usize>(user: User, order: &SpotOrder, reply: &Option<Vec<u64>>, state: &mut State<GAP>) {
    if let Some(token) = state.uncovered_token(user, order, reply) {
        state.cancel_spending(user, token);
    }
}

//! Per-order account abstraction at 0x2c3a010 and 0x2c3b470.
//! See RE-010-node115-exchange-placement-accounts.
use super::{Address, Admission, Book, DispatchError, HandlerContext, Route};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderLocation {
    /// DEX index, resolved to its quote token only on a wrapped path.
    Perpetual(usize),
    /// Token consumed by this side of the spot order.
    Spot(usize),
}

impl Admission<'_> {
    /// 0x23ed053 reaches descriptor two directly, with the maker's key.
    pub fn prepare_perp_maker(
        &mut self,
        user: Address,
        book: &mut impl Book,
        dex: usize,
        class_four: bool,
    ) -> Result<(), DispatchError> {
        let token = Route::dex(book, dex)?.token;
        let route = Route {
            user,
            token,
            class_four,
            in_overrides: self.overrides.resolve(&user).is_some(),
        };
        route.sweep(self, book)?;
        route.prepare_token(self, book, token, Some(dex), true)
    }

    /// Descriptor two, as supplied by the ordinary order wrappers.
    /// The operation returns its saved result and the live +0x42af flag.
    pub fn with_order_account<R, B: Book>(
        &mut self,
        user: Address,
        ctx: &HandlerContext,
        book: &mut B,
        location: OrderLocation,
        enabled: bool,
        execute: impl FnOnce(&mut Self, &mut B) -> (R, bool),
    ) -> Result<R, DispatchError> {
        let class = self.accounts.windows.check(user, ctx)?;
        let in_overrides = self.overrides.resolve(&user).is_some();
        let route = |token| Route {
            user,
            token,
            class_four: class == Some(4),
            in_overrides,
        };
        let dex_move = match location {
            OrderLocation::Perpetual(index)
                if index != 0
                    && enabled
                    && !ctx.flag_7b9
                    && ctx.transfer_classes.get(&user) == Some(&2) =>
            {
                Some(index)
            }
            _ => None,
        };
        let wrapped = if class.is_some() {
            let (token, dex) = match location {
                OrderLocation::Perpetual(index) => (Route::dex(book, index)?.token, Some(index)),
                OrderLocation::Spot(token) => (token, None),
            };
            let account = route(token);
            account.sweep(self, book)?;
            account.prepare_token(self, book, token, dex, true)?;
            Some((account, dex))
        } else {
            if let Some(index) = dex_move {
                let token = Route::dex(book, index)?.token;
                route(token).between(
                    self,
                    book,
                    token,
                    (token == 0).then_some(0),
                    Some(index),
                    None,
                )?;
            }
            None
        };

        self.accounts.outcomes.split_count = self.accounts.outcomes.split_count.saturating_add(1);
        let (result, still_enabled) = execute(self, book);
        self.accounts.outcomes.split_count = self.accounts.outcomes.split_count.saturating_sub(1);

        if let Some((account, dex)) = wrapped {
            account.restore_token(self, book, account.token, dex)?;
        } else if let Some(index) = dex_move.filter(|_| still_enabled) {
            let token = Route::dex(book, index)?.token;
            route(token).between(
                self,
                book,
                token,
                Some(index),
                (token == 0).then_some(0),
                None,
            )?;
        }
        Ok(result)
    }
}

impl Admission<'_> {
    /// Adjusted asks at 0x2c32190 and 0x2c321bb restore the quote and
    /// base independently. Spot-to-spot still increments both move counts.
    pub fn restore_spot_borrow_token(
        &mut self,
        user: Address,
        book: &mut impl Book,
        token: usize,
    ) -> Result<(), DispatchError> {
        Route {
            user,
            token,
            class_four: true,
            // Both endpoints are spot, so 0x2a83f90 skips the override lookup.
            in_overrides: false,
        }
        .restore_token(self, book, token, None)
    }
}

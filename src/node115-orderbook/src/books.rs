//! Multi-asset orderbook collection (`l1/src/books.rs`).

use std::collections::BTreeMap;

use node115_assets::qtys::{OverflowSink, Px};
use node115_fees::UserAddress;

use crate::matching::{
    Book, BookRiskOracle, CancelError, InsertError, InsertOrderRequest, InsertOutcome,
    ModifyError, ModifyOrderRequest,
};
use crate::slab::OrderRecord;

/// Collection of per-asset `Book` instances keyed by asset ID (`PerpAsset` or `SpotAsset`).
#[derive(Clone, Debug, Default)]
pub struct Books<A: Ord> {
    books: BTreeMap<A, Book>,
}

impl<A: Ord> Books<A> {
    pub fn new() -> Self {
        Self {
            books: BTreeMap::new(),
        }
    }

    pub fn get(&self, asset: &A) -> Option<&Book> {
        self.books.get(asset)
    }

    pub fn get_mut(&mut self, asset: &A) -> Option<&mut Book> {
        self.books.get_mut(asset)
    }

    pub fn entry_or_default(&mut self, asset: A) -> &mut Book {
        self.books.entry(asset).or_default()
    }

    pub fn len(&self) -> usize {
        self.books.len()
    }

    pub fn is_empty(&self) -> bool {
        self.books.is_empty()
    }

    /// Iterate over all `(asset, book)` pairs in ascending asset order.
    pub fn iter(&self) -> impl Iterator<Item = (&A, &Book)> {
        self.books.iter()
    }

    /// Collect all resting orders for `user` across every asset in deterministic `(asset, oid)` order.
    pub fn open_orders_for_user(&self, user: &UserAddress) -> Vec<(&A, &OrderRecord)> {
        let mut out = Vec::new();
        for (asset, book) in &self.books {
            for order in book.open_orders_for_user(user) {
                out.push((asset, order));
            }
        }
        out
    }

    pub fn bbo(&self, asset: &A) -> (Option<Px>, Option<Px>) {
        self.books
            .get(asset)
            .map(Book::bbo)
            .unwrap_or((None, None))
    }

    pub fn insert_order(
        &mut self,
        asset: A,
        req: InsertOrderRequest,
        risk: &mut impl BookRiskOracle,
        sink: &mut impl OverflowSink,
    ) -> Result<InsertOutcome, InsertError> {
        if let Some(book) = self.books.get_mut(&asset) {
            return book.insert_order(req, risk, sink);
        }
        // A rejected first order for an asset must not leave an empty book
        // behind in the collection: `entry_or_default` before validation
        // made `len`/`iter` report assets that never accepted an order.
        // Run the insert on a scratch book and keep it only when the order
        // was accepted or something is resting in it.
        let mut book = Book::default();
        let outcome = book.insert_order(req, risk, sink);
        if outcome.is_ok() || book.total_open_orders() > 0 {
            self.books.insert(asset, book);
        }
        outcome
    }

    pub fn cancel_order(
        &mut self,
        asset: &A,
        user: &UserAddress,
        oid: u64,
        sink: &mut impl OverflowSink,
    ) -> Result<OrderRecord, CancelError> {
        self.books
            .get_mut(asset)
            .ok_or(CancelError::NotFound)?
            .cancel_order(user, oid, sink)
    }

    pub fn cancel_by_cloid(
        &mut self,
        asset: &A,
        user: &UserAddress,
        cloid: [u8; 16],
        sink: &mut impl OverflowSink,
    ) -> Result<OrderRecord, CancelError> {
        self.books
            .get_mut(asset)
            .ok_or(CancelError::NotFound)?
            .cancel_by_cloid(user, cloid, sink)
    }

    pub fn modify_order(
        &mut self,
        asset: &A,
        req: ModifyOrderRequest,
        risk: &mut impl BookRiskOracle,
        sink: &mut impl OverflowSink,
    ) -> Result<(OrderRecord, InsertOutcome), ModifyError> {
        self.books
            .get_mut(asset)
            .ok_or(ModifyError::Cancel(CancelError::NotFound))?
            .modify_order(req, risk, sink)
    }
}

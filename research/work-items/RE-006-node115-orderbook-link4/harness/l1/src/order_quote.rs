//! Quote for one resting spot order of a given user.
//!
//! `book.index_of(oid)` -> `entries[i]` -> slab slot; a vacant slot, another
//! owner or a quote error all give 0.
macro_rules! order_quote {
    ($name:ident, $ex:ident, $quote:ident) => {
        #[inline(never)]
        pub fn $name(ex: &crate::ex::$ex, side: u32, asset: usize, user: &[u8; 20], oid: u64) -> u64 {
            let book = &ex.spot[asset];
            if let Some(o) = book.order(oid) {
                if o.user == *user {
                    return match crate::margin::$quote(side, asset, o.limit_px, o.sz, ex) {
                        Ok(v) => v,
                        Err(_e) => 0,
                    };
                }
            }
            0
        }
    };
}
order_quote!(order_quote_t556c5e0, M, quote_m);
order_quote!(order_quote_t556c780, L, quote_l);

macro_rules! perp_order_quote {
    ($name:ident, $ex:ident, $book:ident, $quote:ident) => {
        #[inline(never)]
        pub fn $name(ex: &crate::ex::$ex, side: u32, asset: usize, user: &[u8; 20], oid: u64) -> u64 {
            let book = crate::perp_book::$book(asset, ex);
            if let Some(o) = book.order(oid) {
                if o.user == *user {
                    return match crate::margin::$quote(side, asset, o.limit_px, o.sz, ex) {
                        Ok(v) => v,
                        Err(_e) => 0,
                    };
                }
            }
            0
        }
    };
}
perp_order_quote!(order_quote_t556c460, L, book_l, pquote_l);
perp_order_quote!(order_quote_t556c920, M, book_m, pquote_m);

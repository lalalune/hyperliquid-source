//! Independently authored node #115 `l1` order-book reconstructions.
#![forbid(unsafe_code)]
#![allow(dead_code, private_interfaces)]
pub mod books;
pub mod cancel;
mod err;
pub mod events;
pub mod ex;
pub mod insert;
pub mod level;
pub mod link;
pub mod margin;
pub mod order;
pub mod order_quote;
pub mod link4;
pub mod link4map;
pub mod link4reg;
pub mod link4l;
pub mod perp_book;
pub mod priority_map;
pub mod qty;
pub mod slab;
pub mod spot_cancel;
pub mod unlink;
pub mod with_books;

/// Keep every reconstructed function alive through ThinLTO.
#[inline(never)]
pub fn anchor_all() {
    use std::hint::black_box as b;
    b(hl_re006_ob_top::top_orders as fn(&_) -> _);
    b(hl_re006_ob_book::side_levels::walk_l as fn(&_, &_, &_, _, &_, _, _, &mut _) -> _);
    b(hl_re006_ob_book::side_levels::walk_m as fn(&_, &_, &_, _, &_, _, _, &mut _) -> _);
    b(with_books::with_books as fn(&'static [usize], &'static [usize], &'static books::Books) -> _);
    b(order_quote::order_quote_t556c5e0 as fn(&ex::M, u32, usize, &[u8; 20], u64) -> u64);
    b(order_quote::order_quote_t556c780 as fn(&ex::L, u32, usize, &[u8; 20], u64) -> u64);
    b(order_quote::order_quote_t556c460 as fn(&ex::L, u32, usize, &[u8; 20], u64) -> u64);
    b(order_quote::order_quote_t556c920 as fn(&ex::M, u32, usize, &[u8; 20], u64) -> u64);
    b(link4::link4 as fn(&mut link4::M, &link4::Act) -> _);
    b(link4l::link4_l as fn(&mut link4::ML, &link4::Act) -> _);
    b(spot_cancel::l::call as fn(&ex::L, usize, &u64, u64, bool) -> _);
    b(spot_cancel::m::call as fn(&ex::M, usize, &u64, u64, bool) -> _);
    b(spot_cancel::m2::call as fn(&ex::M2, usize, &u64, u64, bool) -> _);
    b(events::commit_m2 as fn(_, &ex::M2));
    b(cancel::cancel_m2 as fn(&books::Book, u64, &u64, &ex::M2, &mut Vec<_>, bool) -> _);
    b(margin::quote_m as fn(u32, usize, u64, u64, &ex::M) -> _);
    b(margin::quote_l as fn(u32, usize, u64, u64, &ex::L) -> _);
    b(events::commit_m as fn(_, &ex::M));
    b(events::commit_l as fn(_, &ex::L));
    b(events::describe as fn(u32, usize, &u64) -> u32);
    b(cancel::cancel_m as fn(&books::Book, u64, &u64, &ex::M, &mut Vec<_>, bool) -> _);
    b(cancel::cancel_l as fn(&books::Book, u64, &u64, &ex::L, &mut Vec<_>, bool) -> _);
    b(books::Book::index_of as fn(&books::Book, u64) -> _);
    use hl_re006_ob_ext::{BookEvent2b8, BookEvent2c8};
    use slab::Slab;
    b(priority_map::PriorityMap::remove as fn(&mut _, &_) -> _);
    b(Slab::take_order::<u64> as fn(&mut _, usize, &mut Vec<u64>) -> _);
    b(Slab::unlink_order_caller::<BookEvent2b8> as fn(&mut _, usize, usize, &mut Vec<_>, &mut u64, Option<&'static mut _>) -> _);
    b(Slab::unlink_order_caller::<BookEvent2c8> as fn(&mut _, usize, usize, &mut Vec<_>, &mut u64, Option<&'static mut _>) -> _);
    b(Slab::link::<BookEvent2b8> as fn(&mut _, _, usize, &mut Vec<_>, &mut u64, &mut level::Level, Option<usize>) -> usize);
    b(Slab::link::<BookEvent2c8> as fn(&mut _, _, usize, &mut Vec<_>, &mut u64, &mut level::Level, Option<usize>) -> usize);
    b(slab::BookCore::rest::<BookEvent2b8> as fn(&mut _, _, &_, f64, &mut Vec<_>) -> usize);
    b(slab::BookCore::rest::<BookEvent2c8> as fn(&mut _, _, &_, f64, &mut Vec<_>) -> usize);
}

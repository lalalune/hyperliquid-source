//! The vector of one record, in a module of its own: the closure passes the link word it has already read.
use crate::wide::{Item, Mode};
use std::num::NonZeroU64;
pub fn items(link: Option<NonZeroU64>, mode: &Mode) -> Vec<Item> {
    match *mode {
        Mode::A | Mode::B => Vec::new(),
        Mode::C => if link.is_some() { vec![Item::Linked(link.map_or(0, NonZeroU64::get))] } else { Vec::new() },
        Mode::D | Mode::E => vec![Item::Linked(link.map_or(0, NonZeroU64::get))],
    }
}

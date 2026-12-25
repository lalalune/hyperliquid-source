//! Retain the two addressable entry methods for the registered 22-byte user layout.
type Flags = (bool, bool);
type Entry = base::l1_map::Entry<'static, [u8; 20], Option<Flags>>;
pub static DEFAULT: fn(Entry) -> &'static mut Option<Flags> = Entry::or_default;
pub static INSERT: fn(Entry, Option<Flags>) -> &'static mut Option<Flags> = Entry::or_insert;

//! MIT. Harness for the self-check of a book (0x58e74c0, 0x58e8970). Never run.
pub mod book;
pub mod drive;
pub mod l1map;
pub mod level;
pub mod others;
pub mod qtys;
pub mod slots;
fn main() {
    std::hint::black_box(book::Book::check as fn(&book::Book, bool));
}

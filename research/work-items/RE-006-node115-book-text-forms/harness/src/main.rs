use book_text::index::parse_index;
use book_text::sides::{Levels, Orders, SideMap};
use std::hint::black_box;

fn main() {
    let r: Result<u64, serde_json::Error> = parse_index(black_box("0x12"));
    black_box(r.is_ok());
    if let Some((a, b)) = black_box(None::<(&SideMap<Levels>, &SideMap<Orders>)>) {
        black_box(format!("{:?}{:?}", *a, *b));
    }
}

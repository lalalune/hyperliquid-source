// MIT. Retain the complete range specialization through ThinLTO; not executed.
extern crate range;
fn main() { std::hint::black_box(range::priority_range as fn(_, _) -> _); }

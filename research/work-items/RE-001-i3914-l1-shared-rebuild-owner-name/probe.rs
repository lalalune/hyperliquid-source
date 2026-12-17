#[path = "../../../src/node115-token-id/src/owner_lookup.rs"]
mod owner_lookup;
use owner_lookup::OwnerLookup;
use std::hint::black_box;
fn main() {
    let rows = [(String::from("HYPE"), [17; 20])];
    let ring = OwnerLookup::Ring(rows.clone().into());
    let tree = OwnerLookup::Tree(rows.into());
    let key = black_box(String::from("HYPE"));
    black_box(black_box(&ring).get(&key));
    black_box(black_box(&tree).get(&key));
}

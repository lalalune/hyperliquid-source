// The allocator and the two concrete types come from the same state probe as the visitors.
use alt_state_decode::{CValidator, CValidatorProfile};
type Row = (CValidator, CValidatorProfile);
type Rows = std::vec::IntoIter<Row>;

fn collect(rows: Rows) -> Vec<Row> {
    rows.collect()
}

fn tree(rows: Rows) -> std::collections::BTreeMap<CValidator, CValidatorProfile> {
    rows.collect()
}

fn main() {
    std::hint::black_box(collect as fn(_) -> _);
    std::hint::black_box(tree as fn(_) -> _);
}

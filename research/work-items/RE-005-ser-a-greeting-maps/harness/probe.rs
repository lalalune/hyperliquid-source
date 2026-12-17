#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Same field types as the fork's BlockSignature. There is no signature validation.
#[derive(Debug, PartialEq, Eq)]
pub struct BlockSignature {
    pub limbs: [u64; 8],
    pub recovery: u8,
}
type Row = ([u8; 20], BlockSignature);
mod normalized;

#[inline(never)]
fn first_wins(rows: &mut Vec<Row>) {
    rows.dedup_by(|later, kept| later.0 == kept.0);
}
fn main() {
    std::hint::black_box(normalized::SignatureMap::from_wire as fn(Vec<Row>) -> _);
    std::hint::black_box(first_wins as fn(&mut Vec<Row>));
}

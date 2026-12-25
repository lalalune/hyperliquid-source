use lookup38::{EvmTxLookup, read, skip};
fn main() {
    std::hint::black_box(read as fn(Option<&[u8]>) -> Option<EvmTxLookup>);
    std::hint::black_box(skip as fn(&[u8]) -> _);
}

use alloy_trie::nodes::LeafNodeRef;
use alloy_rlp::Encodable;
fn main() {
    std::hint::black_box(LeafNodeRef::length as *const ());
    std::hint::black_box(LeafNodeRef::encode as *const ());
}

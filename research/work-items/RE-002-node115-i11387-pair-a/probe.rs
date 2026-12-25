// MIT. The verifier assembles layout.rs from unmodified, archive-pinned
// RlpNode declarations and methods. Only the length and data layout matter.
include!("layout.rs");

#[unsafe(no_mangle)]
pub fn layout() -> u64 {
    size_of::<RlpNode>() as u64 | (align_of::<RlpNode>() as u64) << 32
}

#[unsafe(no_mangle)]
pub fn last_full(stack: &[RlpNode]) -> bool {
    stack
        .last()
        .is_some_and(|node| node.as_slice().len() == MAX)
}

#[unsafe(no_mangle)]
pub fn store(dst: &mut RlpNode, word: &[u8; 32]) {
    let mut bytes = [0u8; 33];
    bytes[0] = 0x80 + 32;
    bytes[1..].copy_from_slice(word);
    *dst = RlpNode::from_raw(&bytes).unwrap();
}

#[unsafe(no_mangle)]
pub fn view(node: &RlpNode) -> &[u8] {
    node.as_slice()
}

// MIT; independently authored from the bounded #115 instruction observations.
// Helpers remain explicit Rust-ABI boundaries, not recovered implementations.
#[repr(u32)]
pub enum Node<'a> {
    Static(u32, &'a [u8;40]),
    StaticGroup(Vec<Node<'a>>),
    Dynamic(u32, &'a [u8;40]),
    DynamicGroup(Vec<Node<'a>>),
    Array(Vec<Node<'a>>),
}
extern "Rust" {
    fn head_size(node: &Node<'_>) -> u32;
    fn tail_size(node: &Node<'_>) -> u32;
    fn write_head(node: &Node<'_>, out: &mut Vec<[u8;32]>, offset: u32);
    fn write_raw(out: &mut Vec<[u8;32]>, token: &[u8;40]);
}
#[inline(never)]
#[no_mangle]
pub fn append_sequence(out: &mut Vec<[u8;32]>, nodes: &[Node<'_>]) {
    let mut offset = 0u32;
    for node in nodes {
        offset = offset.checked_add(unsafe { head_size(node) }).expect("head sum overflow");
    }
    for node in nodes {
        unsafe { write_head(node, out, offset); }
        offset = offset.checked_add(unsafe { tail_size(node) }).expect("tail sum overflow");
    }
    for node in nodes {
        match node {
            Node::Static(..) | Node::StaticGroup(..) => {},
            Node::Dynamic(_, token) => unsafe { write_raw(out, token); },
            Node::DynamicGroup(children) => append_sequence(out, children),
            Node::Array(children) => {
                let mut word = [0;32];
                word[28..].copy_from_slice(&(children.len() as u32).to_be_bytes());
                out.push(word);
                append_sequence(out, children);
            }
        }
    }
}

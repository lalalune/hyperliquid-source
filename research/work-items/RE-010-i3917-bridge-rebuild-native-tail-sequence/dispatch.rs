// MIT; independently authored from the bounded #115 instruction observations.
// Helpers remain explicit Rust-ABI boundaries, not recovered implementations.
// Output Vec layout is compiler-specific and asserted by the fixture driver.
// external_grow must preserve length, grow capacity, and maintain allocation validity.
// Valid Vec lengths cannot reach usize::MAX; wrapping increment encodes that invariant.
#[repr(u32)]
pub enum Node<'a> {
    Static(u32, &'a [u8;40]),
    StaticGroup(Vec<Node<'a>>),
    Dynamic(u32, &'a [u8;40]),
    DynamicGroup(Vec<Node<'a>>),
    Array(Vec<Node<'a>>),
}
extern "Rust" {
    fn external_grow(o:&mut Vec<[u8;32]>);
    fn external_head_size(node: &Node<'_>) -> u32;
    fn external_tail_size(node: &Node<'_>) -> u32;
    fn external_write_head(node: &Node<'_>, out: &mut Vec<[u8;32]>, offset: u32);
    fn external_write_raw(out: &mut Vec<[u8;32]>, token: &[u8;40]);
}
#[inline(never)]
fn append_sequence(out: &mut Vec<[u8;32]>, nodes: &[Node<'_>]) {
    let mut offset: u32 = nodes.iter().map(|n| unsafe { head_size(n) }).sum();
    for node in nodes {
        unsafe { write_head(node, out, offset); }
        offset = offset + unsafe { tail_size(node) };
    }
    nodes.iter().for_each(|node| {
        match node {
            Node::Static(..) | Node::StaticGroup(..) => {},
            Node::Dynamic(_, token) => unsafe { write_raw(out, token); },
            Node::Array(children) => {
                let mut word = [0;32];
                word[28..].copy_from_slice(&(children.len() as u32).to_be_bytes());
                unsafe {
                    let v = out as *mut Vec<[u8;32]> as *mut usize;
                    let len = *v.add(2);
                    if len == *v { external_grow(out); }
                    // Reacquire after the mutable helper reborrow.
                    let v = out as *mut Vec<[u8;32]> as *mut usize;
                    let ptr = *v.add(1) as *mut [u8;32];
                    ptr.add(len).write(word);
                    *v.add(2) = len.wrapping_add(1);
                }
                append_sequence(out, children);
            }
            Node::DynamicGroup(children) => append_sequence(out, children),
        }
    });
}

#[inline(never)] unsafe fn head_size(n:&Node<'_>)->u32 { external_head_size(n) }
#[inline(never)] unsafe fn tail_size(n:&Node<'_>)->u32 { external_tail_size(n) }
#[inline(never)] unsafe fn write_head(n:&Node<'_>, o:&mut Vec<[u8;32]>, x:u32) { external_write_head(n,o,x) }
#[inline(never)] unsafe fn write_raw(o:&mut Vec<[u8;32]>, n:&[u8;40]) { external_write_raw(o,n) }
#[no_mangle] pub fn entry(o:&mut Vec<[u8;32]>, n:&[Node<'_>]) { append_sequence(o,n) }

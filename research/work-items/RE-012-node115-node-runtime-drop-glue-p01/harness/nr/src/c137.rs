use crate::*;
// The node is a stand-in for the value the closure owns; only its size, alignment and offset 0 are fixed.
#[repr(C, align(16))]
pub struct Node { f: Fnode, u: Unw<664, 1> }
const _: () = assert!(std::mem::size_of::<Node>() == 0x6c0);
#[inline(never)]
fn spawn(mut n: Node, e: u32, a: [u64; 4], b: [u64; 5], d: u64) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || { let n = &mut n; fastrun(&mut n.f, e, a, b, d) })
}
pub fn go() -> usize {
    let h = black_box(spawn(Node { f: Fnode { x: [0; 213] }, u: unw() }, black_box(1), [0; 4], [0; 5], 3));
    let _ = h.join();
    pin::<Node>()
}

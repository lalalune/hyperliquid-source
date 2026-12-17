// MIT. Independent native-layout projection; only valid stable row storage is admitted.
#![allow(improper_ctypes)]
#[repr(C)]
pub struct Rows { pub capacity: usize, pub pointer: usize, pub head: usize, pub length: usize }
#[repr(C)]
pub struct House { pub prefix: [u8;0x378], pub kind: usize, pub gap: [u8;0x88], pub rows: Rows, pub tail: [u8;0xe8] }
#[repr(C)]
pub struct Houses { pub capacity: usize, pub pointer: *const House, pub length: usize }
#[repr(C)]
pub struct Search { pub miss: u64, pub node: *const u8, pub height: usize, pub index: usize }
#[repr(C)]
pub struct RingSearch { pub miss: usize, pub index: usize }
#[repr(C, align(16))]
pub struct Output { pub tag: u16, pub class: u8, pub rest: [u8;109] }
extern "Rust" {
    fn tree_search(root: usize, height: usize, user: &[u8;20]) -> Search;
    fn ring_search(rows: &Rows, user: &[u8;20]) -> RingSearch;
    fn no_dex() -> !;
}
const TREE: usize=1usize<<63;
// Observed native entry ABI: RDI output, RSI user, RDX index, RCX descriptor, R8 flag.
// Callee bodies, full error representation and native panic/unwind remain external.
#[no_mangle]
#[inline(never)]
pub unsafe fn approval(out: &mut Output, user: &[u8;20], index: usize, houses: &Houses, reducing: bool) -> *mut Output {
    if index >= houses.length { no_dex() }
    let h=&*houses.pointer.add(index);
    let rows=&h.rows;
    if h.kind == TREE || rows.capacity == TREE+1 { out.tag=0x1a2; out.class=1; return out }
    let flag = if rows.capacity == TREE {
        if rows.pointer == 0 {out.tag=0x19d;return out}
        let s=tree_search(rows.pointer,rows.head,user);
        if s.miss as u32 == 1 {out.tag=0x19d;return out}
        *s.node.add(0xe8usize.wrapping_add(s.index.wrapping_mul(2)))
    } else {
        let s=ring_search(rows,user);
        if s.miss & 1 != 0 || s.index >= rows.length {out.tag=0x19d;return out}
        let physical=s.index.wrapping_add(rows.head);
        let physical=physical.wrapping_sub(if physical >= rows.capacity {rows.capacity} else {0});
        *((rows.pointer as *const u8).add(physical.wrapping_mul(22).wrapping_add(20)))
    };
    if flag==2 {out.tag=0x19d;return out}
    if !reducing && flag&1 != 0 {out.tag=0x120;return out}
    out.tag=0x1a2;
    out.class=(rows.capacity==TREE+1) as u8;
    out
}

#[cfg(test)]
#[path="checks.rs"]
mod checks;

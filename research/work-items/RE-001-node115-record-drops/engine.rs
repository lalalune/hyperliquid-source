use bytes::Bytes;
use std::collections::BTreeSet;
#[repr(C)]
struct Header {
    pre: (std::mem::ManuallyDrop<Vec<u8>>, [u64; 5]),
    bytes: Bytes,
    tail: [u64; 90],
}
#[repr(C)]
struct Body([u64; 9]);
#[repr(C)]
struct Block(Header, Body);
#[repr(C)]
struct Context(std::mem::ManuallyDrop<Vec<u8>>, [u64; 115]);
unsafe extern "Rust" {
    fn release_context(c: &mut Context);
    fn release_body(b: &mut Body);
}
impl Drop for Context {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_context(self) }
    }
}
impl Drop for Body {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_body(self) }
    }
}
#[repr(C)]
struct Token {
    pre: [u64; 5],
    data: Option<Bytes>,
    rest: [u64; 15],
}
enum Transfers {
    Queue(VecDeque<[u64; 4]>),
    Map(BTreeMap<[u8; 20], [u32; 2]>),
}
#[repr(C)]
struct WithHeight(Block, Option<u64>);
pub struct Engine {
    state: Record,
    latest: WithHeight,
    small: Context,
    big: Context,
    init: bool,
    native: Vec<[u64; 7]>,
    erc: Vec<Token>,
    enabled: bool,
    disabled: BTreeSet<(u8, usize)>,
    put: Transfers,
    ul: bool,
    ub: [u64; 4],
    ft: VecDeque<Token>,
    dt: bool,
}
const _: () = assert!(size_of::<Engine>() == 9944);
#[unsafe(no_mangle)]
pub fn engine_drop() -> unsafe fn(*mut Engine) {
    drop_in_place
}
#[unsafe(no_mangle)]
fn advance(
    i: &mut std::collections::btree_map::IntoIter<[u8; 20], [u32; 2]>,
) -> Option<([u8; 20], [u32; 2])> {
    i.next()
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Engine, state) == 0);
    assert!(offset_of!(Engine, latest) == 6976);
    assert!(offset_of!(Engine, latest) + offset_of!(WithHeight, 1) == 7864);
    assert!(offset_of!(Engine, small) == 7880);
    assert!(offset_of!(Engine, big) == 8824);
    assert!(offset_of!(Engine, init) == 9936);
    assert!(offset_of!(Engine, native) == 9768);
    assert!(offset_of!(Engine, erc) == 9792);
    assert!(offset_of!(Engine, enabled) == 9937);
    assert!(offset_of!(Engine, disabled) == 9880);
    assert!(offset_of!(Engine, put) == 9848);
    assert!(offset_of!(Engine, ul) == 9938);
    assert!(offset_of!(Engine, ub) == 9904);
    assert!(offset_of!(Engine, ft) == 9816);
    assert!(offset_of!(Engine, dt) == 9939);
};

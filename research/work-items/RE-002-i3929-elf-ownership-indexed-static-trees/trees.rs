// Independently authored MIT data reconstruction. Pointer fields are symbolic;
// original instruction/data bytes are never included in this Rust source.
#![allow(non_upper_case_globals)]
#[repr(C)]
pub struct Node { named: u64, name: *const u8, count: usize, children: *const Node, handler: Option<unsafe extern "C" fn()> }
unsafe impl Sync for Node {}
impl Node {
 const fn leaf(name: *const u8, handler: unsafe extern "C" fn()) -> Self {
  Self { named: 1, name, count: 0, children: std::ptr::null(), handler: Some(handler) }
 }
 const fn branch(name: *const u8, children: &'static [Node]) -> Self {
  Self { named: 1, name, count: children.len(), children: children.as_ptr(), handler: None }
 }
}
type IndexCallback = unsafe extern "C" fn(*mut u8, *const usize, usize, usize) -> *const Node;
#[repr(C)]
pub struct Indexed { named: u64, callback: IndexCallback }
extern "C" {
 fn h_6375c10();
 fn h_6375e30();
 fn h_6376010();
 fn h_6376240();
 fn h_63765e0();
 fn h_6388e80();
 fn h_6389150();
 fn h_6389420();
 fn h_63896f0();
 fn h_63899c0();
 fn h_6389c90();
 fn h_63960e0();
 fn h_63963b0();
 fn h_6396680();
 fn h_6396950();
 fn h_6396c20();
 fn h_6396ef0();
 fn h_63971c0();
 fn h_6397490();
 fn h_6397760();
 fn h_6397a30();
 fn h_6397d00();
 fn h_6397fa0();
 fn h_6398270();
 fn h_6398540();
 fn h_6398810();
 fn h_6398ae0();
 fn h_6398db0();
 fn h_6399080();
 fn h_6399350();
 fn h_6399620();
 fn h_63998f0();
 fn h_6399bc0();
 fn h_6399e90();
 fn h_639a160();
 fn h_639a430();
 fn h_63a4a10();
 fn h_63a4cf0();
 fn cb_636c7c0(ctx: *mut u8, mib: *const usize, len: usize, index: usize) -> *const Node;
 fn cb_636c7e0(ctx: *mut u8, mib: *const usize, len: usize, index: usize) -> *const Node;
 fn cb_636c800(ctx: *mut u8, mib: *const usize, len: usize, index: usize) -> *const Node;
 fn cb_636c820(ctx: *mut u8, mib: *const usize, len: usize, index: usize) -> *const Node;
 fn cb_636c840(ctx: *mut u8, mib: *const usize, len: usize, index: usize) -> *const Node;
 fn cb_636c860(ctx: *mut u8, mib: *const usize, len: usize, index: usize) -> *const Node;
}
#[no_mangle]
pub static s_435432: [u8; 13] = *b"num_spin_acq\0";
#[no_mangle]
pub static s_43543f: [u8; 13] = *b"nactive_huge\0";
#[no_mangle]
pub static s_435458: [u8; 10] = *b"nretained\0";
#[no_mangle]
pub static s_435462: [u8; 12] = *b"dirty_bytes\0";
#[no_mangle]
pub static s_437633: [u8; 8] = *b"ndalloc\0";
#[no_mangle]
pub static s_4376fd: [u8; 1] = *b"\0";
#[no_mangle]
pub static s_4396f6: [u8; 17] = *b"num_owner_switch\0";
#[no_mangle]
pub static s_439721: [u8; 14] = *b"nonfull_slabs\0";
#[no_mangle]
pub static s_43973f: [u8; 6] = *b"nregs\0";
#[no_mangle]
pub static s_43a807: [u8; 9] = *b"nreslabs\0";
#[no_mangle]
pub static s_43b75f: [u8; 8] = *b"num_ops\0";
#[no_mangle]
pub static s_43b77f: [u8; 19] = *b"npageslabs_nonhuge\0";
#[no_mangle]
pub static s_43b792: [u8; 12] = *b"muzzy_bytes\0";
#[no_mangle]
pub static s_43b79e: [u8; 8] = *b"curregs\0";
#[no_mangle]
pub static s_43b7a6: [u8; 8] = *b"nshards\0";
#[no_mangle]
pub static s_43c90c: [u8; 15] = *b"ndirty_nonhuge\0";
#[no_mangle]
pub static s_43d9d4: [u8; 7] = *b"nmuzzy\0";
#[no_mangle]
pub static s_43d9db: [u8; 8] = *b"nmalloc\0";
#[no_mangle]
pub static s_43d9e3: [u8; 6] = *b"mutex\0";
#[no_mangle]
pub static s_43fcc1: [u8; 15] = *b"retained_bytes\0";
#[no_mangle]
pub static s_440c28: [u8; 9] = *b"num_wait\0";
#[no_mangle]
pub static s_440c31: [u8; 7] = *b"nfills\0";
#[no_mangle]
pub static s_441d62: [u8; 13] = *b"max_num_thds\0";
#[no_mangle]
pub static s_442b85: [u8; 12] = *b"ndirty_huge\0";
#[no_mangle]
pub static s_4448ae: [u8; 12] = *b"curlextents\0";
#[no_mangle]
pub static s_4448ba: [u8; 9] = *b"curslabs\0";
#[no_mangle]
pub static s_4467d9: [u8; 14] = *b"max_wait_time\0";
#[no_mangle]
pub static s_447988: [u8; 9] = *b"nflushes\0";
#[no_mangle]
pub static s_447991: [u8; 10] = *b"slab_size\0";
#[no_mangle]
pub static s_4498f0: [u8; 16] = *b"npageslabs_huge\0";
#[no_mangle]
pub static s_44d2d7: [u8; 10] = *b"nrequests\0";
#[no_mangle]
pub static s_44e156: [u8; 5] = *b"size\0";
#[no_mangle]
pub static s_44e1b3: [u8; 16] = *b"total_wait_time\0";
#[no_mangle]
pub static s_44ef74: [u8; 16] = *b"nactive_nonhuge\0";
#[no_mangle]
pub static s_44ef90: [u8; 7] = *b"ndirty\0";
#[no_mangle]
pub static s_45003b: [u8; 7] = *b"nslabs\0";
#[no_mangle]
pub static n_64dbf40: [Node; 1] = [
 Node::branch(s_4376fd.as_ptr(), &n_64dbf80),
];
#[no_mangle]
pub static n_64dbf80: [Node; 6] = [
 Node::leaf(s_43b77f.as_ptr(), h_6389c90),
 Node::leaf(s_4498f0.as_ptr(), h_63899c0),
 Node::leaf(s_44ef74.as_ptr(), h_63896f0),
 Node::leaf(s_43543f.as_ptr(), h_6389420),
 Node::leaf(s_43c90c.as_ptr(), h_6389150),
 Node::leaf(s_442b85.as_ptr(), h_6388e80),
];
#[no_mangle]
pub static n_64dd200: [Node; 1] = [
 Node::branch(s_4376fd.as_ptr(), &n_64dd240),
];
#[no_mangle]
pub static n_64dd240: [Node; 6] = [
 Node::leaf(s_44ef90.as_ptr(), h_6396ef0),
 Node::leaf(s_43d9d4.as_ptr(), h_6396c20),
 Node::leaf(s_435458.as_ptr(), h_6396950),
 Node::leaf(s_435462.as_ptr(), h_6396680),
 Node::leaf(s_43b792.as_ptr(), h_63963b0),
 Node::leaf(s_43fcc1.as_ptr(), h_63960e0),
];
#[no_mangle]
pub static n_64dd340: [Node; 1] = [
 Node::branch(s_4376fd.as_ptr(), &n_64dd380),
];
#[no_mangle]
pub static n_64dd380: [Node; 4] = [
 Node::leaf(s_43d9db.as_ptr(), h_6397a30),
 Node::leaf(s_437633.as_ptr(), h_6397760),
 Node::leaf(s_44d2d7.as_ptr(), h_6397490),
 Node::leaf(s_4448ae.as_ptr(), h_63971c0),
];
#[no_mangle]
pub static n_64dd440: [Node; 1] = [
 Node::branch(s_4376fd.as_ptr(), &n_64dd480),
];
#[no_mangle]
pub static n_64dd480: [Node; 11] = [
 Node::leaf(s_43d9db.as_ptr(), h_639a430),
 Node::leaf(s_437633.as_ptr(), h_639a160),
 Node::leaf(s_44d2d7.as_ptr(), h_6399e90),
 Node::leaf(s_43b79e.as_ptr(), h_6399bc0),
 Node::leaf(s_440c31.as_ptr(), h_63998f0),
 Node::leaf(s_447988.as_ptr(), h_6399620),
 Node::leaf(s_45003b.as_ptr(), h_6399350),
 Node::leaf(s_43a807.as_ptr(), h_6399080),
 Node::leaf(s_4448ba.as_ptr(), h_6398db0),
 Node::leaf(s_439721.as_ptr(), h_6398ae0),
 Node::branch(s_43d9e3.as_ptr(), &n_64dd640),
];
#[no_mangle]
pub static n_64dd640: [Node; 7] = [
 Node::leaf(s_43b75f.as_ptr(), h_6398810),
 Node::leaf(s_440c28.as_ptr(), h_6398540),
 Node::leaf(s_435432.as_ptr(), h_6398270),
 Node::leaf(s_4396f6.as_ptr(), h_6397fa0),
 Node::leaf(s_44e1b3.as_ptr(), h_63a4cf0),
 Node::leaf(s_4467d9.as_ptr(), h_63a4a10),
 Node::leaf(s_441d62.as_ptr(), h_6397d00),
];
#[no_mangle]
pub static n_64ddee0: [Node; 1] = [
 Node::branch(s_4376fd.as_ptr(), &n_64ddf20),
];
#[no_mangle]
pub static n_64ddf20: [Node; 1] = [
 Node::leaf(s_44e156.as_ptr(), h_63765e0),
];
#[no_mangle]
pub static n_64ddf60: [Node; 1] = [
 Node::branch(s_4376fd.as_ptr(), &n_64ddfa0),
];
#[no_mangle]
pub static n_64ddfa0: [Node; 4] = [
 Node::leaf(s_44e156.as_ptr(), h_6375c10),
 Node::leaf(s_43973f.as_ptr(), h_6375e30),
 Node::leaf(s_447991.as_ptr(), h_6376010),
 Node::leaf(s_43b7a6.as_ptr(), h_6376240),
];
#[no_mangle]
pub static d_64ddf50: Indexed = Indexed { named: 0, callback: cb_636c7c0 };
#[no_mangle]
pub static d_64dded0: Indexed = Indexed { named: 0, callback: cb_636c7e0 };
#[no_mangle]
pub static d_64dd420: Indexed = Indexed { named: 0, callback: cb_636c800 };
#[no_mangle]
pub static d_64dd330: Indexed = Indexed { named: 0, callback: cb_636c820 };
#[no_mangle]
pub static d_64dd1e0: Indexed = Indexed { named: 0, callback: cb_636c840 };
#[no_mangle]
pub static d_64dbf20: Indexed = Indexed { named: 0, callback: cb_636c860 };

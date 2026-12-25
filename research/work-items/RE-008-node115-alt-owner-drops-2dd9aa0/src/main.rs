//! Layout models of four owners: the drop of a consensus state part (0x2dd9aa0, copy 0x2a96f10), Vec<T>::drop for a 0xe0-byte T with an
//! optional map (0x2324ec0), the IntoIter::fold of a Vec<()> extend that drops map-or-vector pairs (0x3d3a500) and the drop of
//! a rayon job (0x5a59b10). Offsets, drop order and landing pads are observed; every type and field name here is ours.
//! The program only keeps the functions; it is never run. MIT.
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;
use std::collections::{btree_map, BTreeMap};
use std::hint::black_box;
use std::marker::PhantomData;
use std::mem::{forget, size_of, ManuallyDrop, MaybeUninit};
use std::num::NonZeroUsize;
use std::ptr::{drop_in_place, read, write, NonNull};
use std::sync::atomic::{fence, AtomicUsize, Ordering};

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}
extern "C-unwind" {
    fn ext_drop(p: *mut u8);
    fn ext_next(entry: *mut u8, iter: *mut u8);
    fn ext_step(n: usize);
}
struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;
#[inline(always)]
fn flags(align: NonZeroUsize, size: usize) -> i32 {
    if align.get() <= 16 && align.get() <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(NonZeroUsize::new_unchecked(l.align()), l.size()) {
            0 => _rjem_malloc(l.size()),
            f => _rjem_mallocx(l.size(), f),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), flags(NonZeroUsize::new_unchecked(l.align()), l.size()))
    }
}

// Opaque payloads whose drop is an out-of-line call in #115. The tag keeps the bodies distinct.
macro_rules! opaque { ($($t:ident $f:ident $words:expr, $tag:expr;)*) => {$(
    #[inline(never)] fn $f(p: *mut u8) { black_box($tag as usize); unsafe { ext_drop(p) } }
    #[repr(C)] pub struct $t([u64; $words]);
    impl Drop for $t { #[inline(always)] fn drop(&mut self) { $f(self as *mut Self as *mut u8) } }
)*} }
opaque! {
    First drop_2e066f0 1, 1; Second drop_2de6400 1, 2; RowsA drop_24fb270 1, 3; TreeA drop_247d530 3, 4; RowsB drop_24fb630 1, 5;
    TreeB drop_246df60 3, 6; RowsC drop_2500990 1, 7; Sixth drop_2ddbc50 1, 8; Sender drop_2e02be0 1, 9; RowsD drop_24f9930 1, 10;
    TreeD drop_247dcd0 3, 11; TreeE drop_24726c0 3, 12; Last drop_2df9c40 1, 13;
    Large drop_23114c0 24, 14; Input drop_5b0c670 3, 15; Pair drop_3d63400 8, 16;
    // Glue that #115 calls out of line on the unwind paths and inlines on the normal ones.
    MapAOut drop_2de5f30 4, 17; MapBOut drop_2ddff80 4, 18; MapCOut drop_2de43e0 4, 19; MapDOut drop_2ddee30 4, 20;
    ViewOut drop_2dfe7a0 6, 21; TreeOut drop_246e3a0 3, 22; EitherOut drop_3d540e0 4, 23; ResultOut drop_5a43e70 5, 24;
}

// Reference-counted handles whose slow release is an imported function.
#[repr(transparent)]
pub struct Shared<S: Slow>(NonNull<AtomicUsize>, PhantomData<S>);
pub trait Slow {
    unsafe fn slow(handle: *mut u8);
}
impl<S: Slow> Drop for Shared<S> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if (*self.0.as_ptr()).fetch_sub(1, Ordering::Release) == 1 {
                fence(Ordering::Acquire);
                S::slow(self as *mut Self as *mut u8)
            }
        }
    }
}
macro_rules! slow { ($($t:ident $f:ident;)*) => {$(
    extern "C-unwind" { fn $f(handle: *mut u8); }
    pub struct $t;
    impl Slow for $t { #[inline(always)] unsafe fn slow(handle: *mut u8) { $f(handle) } }
)*} }
slow! { Rejections slow_5a8c110; HandleB slow_5a8e090; HandleC slow_5a8eb50; Greeting slow_5a8b8e0; }

// Field of type T at byte offset O of the owner. Locals of this type drop in reverse declaration order.
struct At<T, const O: usize>(*mut u8, PhantomData<T>);
impl<T, const O: usize> Drop for At<T, O> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { drop_in_place(self.0.add(O) as *mut T) }
    }
}
#[inline(always)]
fn at<T, const O: usize>(p: *mut u8) -> At<T, O> {
    At(p, PhantomData)
}

// ---- 0x2dd9aa0 ----

// Heap buffer { capacity, pointer } of N-byte rows.
struct Buffer<const N: usize>(*mut u8);
impl<const N: usize> Drop for Buffer<N> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let capacity = *(self.0 as *const usize);
            if capacity != 0 {
                _rjem_sdallocx(*(self.0.add(8) as *const *mut u8), capacity.wrapping_mul(N), 0)
            }
        }
    }
}
// Ring of N-byte rows (R drops the rows) or, when the capacity is 1 << 63, tree T.
#[repr(C)]
pub struct Map<R, T, const N: usize>([u64; 4], PhantomData<(R, T)>);
impl<R, T, const N: usize> Drop for Map<R, T, N> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self as *mut Self as *mut u8;
            if *(p as *const u64) == 1 << 63 {
                drop_in_place(p.add(8) as *mut T)
            } else {
                let _buffer = Buffer::<N>(p);
                drop_in_place(p as *mut R)
            }
        }
    }
}
pub struct Owned(u64);
extern "C-unwind" {
    fn ext_owned(p: *mut Owned);
}
impl Drop for Owned {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ext_owned(self) }
    }
}
type TreeC = BTreeMap<[u8; 20], [Owned; 3]>;
type PlainTree = BTreeMap<[u8; 20], u64>;
// Two trees with their own drop glue: its cleanup ends in its own panic_in_cleanup block, as in #115.
#[repr(C)]
pub struct View([u64; 6]);
impl Drop for View {
    #[inline(always)]
    fn drop(&mut self) {
        let p = self as *mut Self as *mut u8;
        let unwound: At<TreeOut, 0x18> = at(p);
        drop(at::<TreeE, 0>(p));
        forget(unwound);
        unsafe { drop_in_place(p.add(0x18) as *mut PlainTree) }
    }
}

#[inline(never)]
#[no_mangle]
pub unsafe fn drop_2dd9aa0(p: *mut u8) {
    let last: At<Last, 0x118> = at(p);
    let handle_c: At<Shared<HandleC>, 0x2c0> = at(p);
    let handle_b: At<Shared<HandleB>, 0x2b8> = at(p);
    let rejections: At<Shared<Rejections>, 0x2b0> = at(p);
    let view: At<ViewOut, 0x248> = at(p);
    let map_d: At<MapDOut, 0x228> = at(p);
    let sender: At<Sender, 0x288> = at(p);
    let bytes = Buffer::<1>(p.add(0xf0));
    let sixth: At<Sixth, 0xa0> = at(p);
    let map_c: At<MapCOut, 0x208> = at(p);
    let map_b: At<MapBOut, 0x1e8> = at(p);
    let map_a: At<MapAOut, 0x1c8> = at(p);
    let second: At<Second, 0x50> = at(p);
    drop(at::<First, 0>(p));
    drop(second);
    forget(map_a);
    drop_in_place(p.add(0x1c8) as *mut Map<RowsA, TreeA, 0x78>);
    forget(map_b);
    drop_in_place(p.add(0x1e8) as *mut Map<RowsB, TreeB, 0x68>);
    forget(map_c);
    drop_in_place(p.add(0x208) as *mut Map<RowsC, TreeC, 0x198>);
    drop(sixth);
    drop(bytes);
    drop(sender);
    forget(map_d);
    drop_in_place(p.add(0x228) as *mut Map<RowsD, TreeD, 0x60>);
    forget(view);
    drop_in_place(p.add(0x248) as *mut View);
    drop(rejections);
    drop(handle_b);
    drop(handle_c);
    drop(last);
}

// Other users of the two iterators, which keep their code out of line.
#[inline(never)]
unsafe fn drop_plain(p: *mut btree_map::IntoIter<[u8; 20], u64>) {
    drop_in_place(p)
}
#[inline(never)]
unsafe fn drop_owned(p: *mut btree_map::IntoIter<[u8; 20], [Owned; 3]>) {
    drop_in_place(p)
}

// ---- 0x2324ec0 and 0x3d3a500 ----

// BTreeMap<K, V> without entry drops, with the layout and drop order of the std type. Its dying_next is a stand-in: with the
// real one a small program inlines it into these loops, which #115 does not. F tells the two monomorphizations apart.
struct NodeRef {
    height: usize,
    node: NonNull<u8>,
}
enum Lazy {
    Root(NodeRef),
    Edge(NodeRef, usize),
}
struct Range {
    front: Option<Lazy>,
    back: Option<Lazy>,
}
struct Iter<const F: usize> {
    range: Range,
    length: usize,
}
pub struct Tree<const F: usize> {
    root: Option<NodeRef>,
    length: usize,
}
type Entry = Option<(NodeRef, usize)>;
macro_rules! steps { ($t:ident; $($n:literal)*) => { $(ext_step($t + $n);)* } }
// Works on copies, so neither pointer is captured, and costs too much to inline, both like the real function.
#[inline(always)]
fn next(tag: usize, out: *mut Entry, iter: *mut u8) {
    unsafe {
        black_box(tag);
        steps!(tag; 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0);
        let mut state = read(iter as *const [u64; 9]);
        let mut entry = [0u64; 3];
        ext_next(entry.as_mut_ptr() as *mut u8, state.as_mut_ptr() as *mut u8);
        write(iter as *mut [u64; 9], state);
        write(out as *mut [u64; 3], entry)
    }
}
fn next_39094e0(out: *mut Entry, iter: *mut u8) {
    next(100, out, iter)
}
fn next_2447f90(out: *mut Entry, iter: *mut u8) {
    next(200, out, iter)
}
impl<const F: usize> Iter<F> {
    #[inline(always)]
    fn dying_next(&mut self) -> Entry {
        let mut entry = MaybeUninit::uninit();
        let iter = self as *mut Self as *mut u8;
        if F == 0 {
            next_39094e0(entry.as_mut_ptr(), iter)
        } else {
            next_2447f90(entry.as_mut_ptr(), iter)
        }
        unsafe { entry.assume_init() }
    }
}
impl<const F: usize> Drop for Iter<F> {
    #[inline]
    fn drop(&mut self) {
        while let Some(_entry) = self.dying_next() {}
    }
}
impl<const F: usize> Tree<F> {
    #[inline]
    fn into_iter(self) -> Iter<F> {
        let me = ManuallyDrop::new(self);
        if let Some(root) = unsafe { read(&me.root) } {
            let front = NodeRef { height: root.height, node: root.node };
            Iter { range: Range { front: Some(Lazy::Root(front)), back: Some(Lazy::Root(root)) }, length: me.length }
        } else {
            Iter { range: Range { front: None, back: None }, length: 0 }
        }
    }
}
impl<const F: usize> Drop for Tree<F> {
    #[inline]
    fn drop(&mut self) {
        drop(unsafe { read(self) }.into_iter())
    }
}

// 0xe0 bytes: an optional tree { tag, tree } at +0, dropped after the value at +0x20.
#[repr(C)]
pub struct Element([u64; 0xe0 / 8]);
// On the unwind path the tree drop is out of line behind the tag check.
struct TreeUnwind(*mut u8);
impl Drop for TreeUnwind {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if *(self.0 as *const u64) != 0 {
                drop_in_place(self.0.add(8) as *mut TreeOut)
            }
        }
    }
}
impl Drop for Element {
    #[inline]
    fn drop(&mut self) {
        let p = self as *mut Self as *mut u8;
        let tree = TreeUnwind(p);
        drop(at::<Large, 0x20>(p));
        forget(tree);
        unsafe {
            if *(p as *const u64) != 0 {
                drop_in_place(p.add(8) as *mut Tree<1>)
            }
        }
    }
}
#[inline(never)]
#[no_mangle]
unsafe fn drop_2324ec0(v: &mut Vec<Element>) {
    drop_in_place(v.as_mut_slice())
}

// Vector of 20-byte rows or, when the capacity is 1 << 63, a tree.
#[repr(C)]
pub struct Either([u64; 4]);
impl Drop for Either {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self as *mut Self as *mut u8;
            if *(p as *const u64) == 1 << 63 {
                drop_in_place(p.add(8) as *mut Tree<0>)
            } else {
                drop_in_place(p as *mut Vec<[u8; 20]>)
            }
        }
    }
}
#[inline(always)]
fn drop_pair(pair: Pair) {
    let mut pair = ManuallyDrop::new(pair);
    let p = &mut pair as *mut _ as *mut u8;
    unsafe {
        let second: At<EitherOut, 0x20> = at(p);
        drop_in_place(p as *mut Either);
        forget(second);
        drop_in_place(p.add(0x20) as *mut Either)
    }
}
#[inline(never)]
pub fn extend_dropped(v: &mut Vec<()>, pairs: std::vec::IntoIter<Pair>) {
    v.extend(pairs.map(|pair| drop_pair(pair)))
}

// ---- 0x5a59b10 ----

// Buffers whose size word is read before the other fields are released (RE-001-i3929-capacity-across-release).
struct Held {
    capacity: usize,
    pointer: *const *mut u8,
}
impl Drop for Held {
    #[inline(always)]
    fn drop(&mut self) {
        if self.capacity != 0 {
            unsafe { _rjem_sdallocx(*self.pointer, self.capacity, 0) }
        }
    }
}
struct HeldRows {
    capacity: usize,
    pointer: *mut u8,
}
impl Drop for HeldRows {
    #[inline(always)]
    fn drop(&mut self) {
        if self.capacity != 0 {
            unsafe { _rjem_sdallocx(self.pointer, self.capacity.wrapping_mul(24), 0) }
        }
    }
}
#[repr(C)]
pub struct Named {
    bytes: ManuallyDrop<Vec<u8>>,
    word: u64,
    handle: ManuallyDrop<Shared<Greeting>>,
}
impl Drop for Named {
    #[inline(always)]
    fn drop(&mut self) {
        let pointer = unsafe { (self as *mut Self as *const *mut u8).add(1) };
        let _bytes = Held { capacity: self.bytes.capacity(), pointer };
        unsafe { ManuallyDrop::drop(&mut self.handle) }
    }
}
#[repr(transparent)]
pub struct Inputs(ManuallyDrop<Vec<Input>>);
impl Drop for Inputs {
    #[inline(always)]
    fn drop(&mut self) {
        let _rows = HeldRows { capacity: self.0.capacity(), pointer: self.0.as_mut_ptr() as *mut u8 };
        unsafe { drop_in_place(self.0.as_mut_slice()) }
    }
}
// Box<dyn Any + Send>. After an unwinding payload drop three guards free it, each small enough for the cold path.
#[repr(C)]
pub struct VTable {
    drop: Option<unsafe extern "C-unwind" fn(*mut u8)>,
    size: usize,
    align: NonZeroUsize,
}
#[repr(C)]
pub struct DynBox {
    data: *mut u8,
    vtable: &'static VTable,
}
struct ReadSize<'a>(&'static VTable, &'a Cell<usize>);
impl Drop for ReadSize<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        self.1.set(self.0.size)
    }
}
struct ReadFlags<'a>(&'static VTable, &'a Cell<usize>, &'a Cell<i32>);
impl Drop for ReadFlags<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        self.2.set(flags(self.0.align, self.1.get()))
    }
}
struct Free<'a>(*mut u8, &'a Cell<usize>, &'a Cell<i32>);
impl Drop for Free<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        if self.1.get() != 0 {
            unsafe { _rjem_sdallocx(self.0, self.1.get(), self.2.get()) }
        }
    }
}
impl Drop for DynBox {
    #[inline(always)]
    fn drop(&mut self) {
        let (data, vtable) = (self.data, self.vtable);
        let (size, bits) = (Cell::new(0), Cell::new(0));
        let free = Free(data, &size, &bits);
        let read_flags = ReadFlags(vtable, &size, &bits);
        let read_size = ReadSize(vtable, &size);
        if let Some(f) = vtable.drop {
            unsafe { f(data) }
        }
        forget(read_size);
        forget(read_flags);
        forget(free);
        if vtable.size != 0 {
            unsafe { _rjem_sdallocx(data, vtable.size, flags(vtable.align, vtable.size)) }
        }
    }
}
/// rayon_core::job::JobResult.
pub enum JobResult<T> {
    None,
    Ok(T),
    Panic(DynBox),
}
const _: () = assert!(size_of::<JobResult<Option<Named>>>() == 0x28 && size_of::<Option<Inputs>>() == 0x18);
#[inline(never)]
#[no_mangle]
unsafe fn drop_5a59b10(p: *mut u8) {
    let result: At<ResultOut, 0x58> = at(p);
    drop_in_place(p as *mut Option<Inputs>);
    forget(result);
    drop_in_place(p.add(0x58) as *mut JobResult<Option<Named>>)
}

fn main() {
    black_box((drop_2dd9aa0 as *const (), drop_plain as *const (), drop_owned as *const ()));
    black_box((drop_2324ec0 as *const (), extend_dropped as *const (), drop_5a59b10 as *const ()));
}

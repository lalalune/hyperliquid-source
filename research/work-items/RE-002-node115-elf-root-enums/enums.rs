use root::{BlankWord, Error, Node, Status, Visit, Word, blank};
use std::alloc::{GlobalAlloc, Layout};
use std::num::{NonZeroU32, NonZeroU64};

unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}

/// The helper of RE-002-node115-elf-root-groups, for structs and arrays.
pub fn group<const N: usize>(out: &mut Node, parts: [&[&dyn Visit]; N]) -> Status {
    let Node::Children(slots) = out else { return Err(Error::NotChildren) };
    let slots: &mut [Option<Node>; N] =
        slots.as_mut_slice().try_into().map_err(|_| Error::ChildCount)?;
    for (part, slot) in parts.into_iter().zip(slots) {
        for item in part {
            item.visit(slot.get_or_insert_with(|| item.children()))?;
        }
    }
    Ok(())
}

/// The enum helper: visit each item in the slot it names. Other slots stay
/// as they are, and the number of slots is not compared.
pub fn fields<const N: usize>(out: &mut Node, parts: [(usize, &dyn Visit); N]) -> Status {
    let Node::Children(slots) = out else { return Err(Error::NotChildren) };
    for (index, item) in parts {
        let slot = slots.get_mut(index).ok_or(Error::NoSlot)?;
        item.visit(slot.get_or_insert_with(|| item.children()))?;
    }
    Ok(())
}

unsafe extern "Rust" {
    safe fn visit_far(item: *const (), out: &mut Node) -> Status;
    safe fn children_far(item: *const ()) -> Node;
    safe fn visit_near(item: *const (), id: usize, out: &mut Node) -> Status;
    safe fn children_near(item: *const (), id: usize) -> Node;
}

/// `count` empty slots, the children of a nested list or struct.
#[inline(always)]
fn empty(count: usize) -> Node {
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        slots.push(None);
    }
    Node::Children(slots)
}

/// A leaf that the visitor reaches through its vtable.
#[repr(transparent)]
pub struct Leaf<T, const ID: usize>(T);

impl<T, const ID: usize> Visit for Leaf<T, ID> {
    fn visit(&self, out: &mut Node) -> Status {
        visit_near(&raw const *self as *const (), ID, out)
    }
    fn children(&self) -> Node {
        children_near(&raw const *self as *const (), ID)
    }
}

/// A leaf of an upstream crate, reached through the GOT.
#[repr(transparent)]
pub struct Far<T>(T);

impl<T> Visit for Far<T> {
    fn visit(&self, out: &mut Node) -> Status {
        visit_far(&raw const *self as *const (), out)
    }
    fn children(&self) -> Node {
        children_far(&raw const *self as *const ())
    }
}

/// As `Far`, but its constructor takes no receiver.
#[repr(transparent)]
pub struct FarBlank<T>(T);

impl<T> Visit for FarBlank<T> {
    fn visit(&self, out: &mut Node) -> Status {
        visit_far(&raw const *self as *const (), out)
    }
    fn children(&self) -> Node {
        blank()
    }
}

#[inline(never)]
fn visit_here<T, const ID: usize>(item: &T, out: &mut Node) -> Status {
    visit_near(&raw const *item as *const (), ID, out)
}

#[inline(never)]
fn children_here<T, const ID: usize>(item: &T) -> Node {
    children_near(&raw const *item as *const (), ID)
}

/// A leaf of the same crate, called directly.
#[repr(transparent)]
pub struct Near<T, const ID: usize>(T);

impl<T, const ID: usize> Visit for Near<T, ID> {
    fn visit(&self, out: &mut Node) -> Status {
        visit_here::<T, ID>(&self.0, out)
    }
    fn children(&self) -> Node {
        children_here::<T, ID>(&self.0)
    }
}

/// As `Near`, but its constructor is that of an upstream leaf without receiver.
#[repr(transparent)]
pub struct NearBlank<T, const ID: usize>(T);

impl<T, const ID: usize> Visit for NearBlank<T, ID> {
    fn visit(&self, out: &mut Node) -> Status {
        visit_here::<T, ID>(&self.0, out)
    }
    fn children(&self) -> Node {
        blank()
    }
}

/// A node with `SLOTS` children of its own, created inline.
#[repr(transparent)]
pub struct List<T, const ID: usize, const SLOTS: usize>(T);

impl<T, const ID: usize, const SLOTS: usize> Visit for List<T, ID, SLOTS> {
    fn visit(&self, out: &mut Node) -> Status {
        visit_here::<T, ID>(&self.0, out)
    }
    fn children(&self) -> Node {
        empty(SLOTS)
    }
}

// Encodings. They decide where rustc keeps an enum tag and how it orders fields.
#[repr(C)]
pub struct Head<A, B>(A, B);
#[repr(C, align(8))]
pub struct WideBool(bool);
#[allow(dead_code)]
#[repr(u8)]
pub enum Byte8 {
    N0, N1, N2, N3, N4, N5, N6, N7,
}
#[allow(dead_code)]
pub enum Vec1 {
    Full(Vec<u8>),
    N0,
}
#[allow(dead_code)]
pub enum Vec2 {
    Full(Vec<u8>),
    N0, N1,
}
#[allow(dead_code)]
pub enum Vec7 {
    Full(Vec<u8>),
    N0, N1, N2, N3, N4, N5, N6,
}
#[allow(dead_code)]
pub enum Vec13 {
    Full(Vec<u8>),
    N0, N1, N2, N3, N4, N5, N6, N7, N8, N9, N10, N11, N12,
}
#[allow(dead_code)]
#[repr(u64)]
pub enum Word2 {
    N0, N1,
}
#[allow(dead_code)]
#[repr(u64)]
pub enum Word3 {
    N0, N1, N2,
}
#[allow(dead_code)]
#[repr(u64)]
pub enum Word20 {
    N0, N1, N2, N3, N4, N5, N6, N7, N8, N9, N10, N11, N12, N13, N14, N15, N16, N17, N18, N19,
}
#[allow(dead_code)]
#[repr(u64)]
pub enum Word134 {
    N0, N1, N2, N3, N4, N5, N6, N7, N8, N9, N10, N11, N12, N13, N14, N15, N16, N17, N18, N19, N20, N21, N22, N23, N24, N25, N26, N27, N28, N29, N30, N31, N32, N33, N34, N35, N36, N37, N38, N39, N40, N41, N42, N43, N44, N45, N46, N47, N48, N49, N50, N51, N52, N53, N54, N55, N56, N57, N58, N59, N60, N61, N62, N63, N64, N65, N66, N67, N68, N69, N70, N71, N72, N73, N74, N75, N76, N77, N78, N79, N80, N81, N82, N83, N84, N85, N86, N87, N88, N89, N90, N91, N92, N93, N94, N95, N96, N97, N98, N99, N100, N101, N102, N103, N104, N105, N106, N107, N108, N109, N110, N111, N112, N113, N114, N115, N116, N117, N118, N119, N120, N121, N122, N123, N124, N125, N126, N127, N128, N129, N130, N131, N132, N133,
}

macro_rules! enums {
    ($($fn:ident, $size:ident: $name:ident, tag slot $last:literal {
        $($tag:literal: $v:ident($($f:ident $slot:literal: $t:ty),*);)+
    })+) => {
        $(#[allow(dead_code)]
        pub enum $name {
            $($v($($t),*)),+
        }
        #[inline(never)]
        #[unsafe(no_mangle)]
        pub fn $fn(x: &$name, out: &mut Node) -> Status {
            match x {
                $($name::$v($($f),*) => {
                    let tag: u64 = $tag;
                    fields(out, [$(($slot, $f),)* ($last, &tag)])
                })+
            }
        }
        #[used]
        #[unsafe(no_mangle)]
        static $size: [usize; 3] = [size_of::<$name>(), align_of::<$name>(), $last + 1];)+

        const ENUMS: &[*const ()] = &[$($fn as *const ()),+];
    };
}

macro_rules! structs {
    ($($fn:ident, $size:ident: $t:ty, $count:literal |$x:ident| $parts:expr;)+) => {
        $(#[inline(never)]
        #[unsafe(no_mangle)]
        pub fn $fn($x: &$t, out: &mut Node) -> Status {
            group(out, $parts)
        }
        #[used]
        #[unsafe(no_mangle)]
        static $size: [usize; 3] = [size_of::<$t>(), align_of::<$t>(), $count];)+

        const STRUCTS: &[*const ()] = &[$($fn as *const ()),+];
    };
}

// Another caller per count. In the target the helpers belong to the node crate
// and stay out of line; one local caller would let LLVM inline them here.
macro_rules! callers {
    ($($n:literal $one:ident $two:ident;)+) => {
        $(#[unsafe(no_mangle)]
        pub fn $one(out: &mut Node, parts: [(usize, &dyn Visit); $n]) -> Status {
            fields(out, parts)
        }
        #[unsafe(no_mangle)]
        pub fn $two(out: &mut Node, parts: [&[&dyn Visit]; $n]) -> Status {
            group(out, parts)
        })+

        const CALLERS: &[*const ()] = &[$($one as *const (), $two as *const ()),+];
    };
}
callers! {
    2 fields_2 group_2; 3 fields_3 group_3; 4 fields_4 group_4; 5 fields_5 group_5;
    6 fields_6 group_6; 7 fields_7 group_7; 8 fields_8 group_8; 9 fields_9 group_9;
}

// Constructors with more slots than RE-002-node115-elf-root-constructors covers.
// Built alone: next to the helpers they change how LLVM inlines the slot drop.
#[cfg(constructors)]
macro_rules! creators {
    ($($name:ident $count:literal;)+) => {
        $(#[unsafe(no_mangle)]
        pub fn $name() -> Node {
            Node::Children((0..$count).map(|_| None).collect())
        })+

        const CREATORS: &[*const ()] = &[$($name as *const ()),+];
    };
}
#[cfg(constructors)]
creators! {
    create_19 19; create_21 21; create_22 22; create_26 26; create_35 35; create_39 39;
    create_93 93; create_156 156;
}

#[cfg(all(not(test), constructors))]
fn main() {
    std::hint::black_box(CREATORS);
}

#[cfg(not(any(test, constructors)))]
fn main() {
    std::hint::black_box([ENUMS, STRUCTS, CALLERS]);
}

#[repr(transparent)]
pub struct One<T>(T);
#[repr(C)]
pub struct Pair<A, B>(A, B);
#[repr(C)]
pub struct Three<A, B, C>(A, B, C);
#[repr(C)]
pub struct Five<A, B, C, D, E>(A, B, C, D, E);

/// Three fields in a node of their own, visited inline by the outer struct.
pub type Inner = Three<Near<[u64; 4], 0>, Near<[u64; 4], 1>, Near<[u8; 32], 2>>;
impl Visit for Inner {
    fn visit(&self, out: &mut Node) -> Status {
        group(out, [&[&self.2], &[&self.0], &[&self.1]])
    }
    fn children(&self) -> Node {
        empty(3)
    }
}

// `fN S: T` is field N, visited in slot S. The tag slot follows all field slots.
// Leaf IDs count the distinct vtables of one visitor in source order.
#[cfg(not(small_payload))]
enums! {
    root_plain2, size_plain2: Plain2, tag slot 0 {
        0: V0();
        1: V1();
    }
    root_plain3, size_plain3: Plain3, tag slot 0 {
        0: V0();
        1: V1();
        2: V2();
    }
    root_plain4, size_plain4: Plain4, tag slot 0 {
        0: V0();
        1: V1();
        2: V2();
        3: V3();
    }
    root_plain5, size_plain5: Plain5, tag slot 0 {
        0: V0();
        1: V1();
        2: V2();
        3: V3();
        4: V4();
    }
    root_plain6, size_plain6: Plain6, tag slot 0 {
        0: V0();
        1: V1();
        2: V2();
        3: V3();
        4: V4();
        5: V5();
    }
    root_plain7, size_plain7: Plain7, tag slot 0 {
        0: V0();
        1: V1();
        2: V2();
        3: V3();
        4: V4();
        5: V5();
        6: V6();
    }
    root_plain8, size_plain8: Plain8, tag slot 0 {
        0: V0();
        1: V1();
        2: V2();
        3: V3();
        4: V4();
        5: V5();
        6: V6();
        7: V7();
    }
    root_35c2d50, size_35c2d50: Root35c2d50, tag slot 1 {
        0: V0(f0 0: Leaf<[u8; 0], 0>);
        1: V1();
    }
    root_35c2e50, size_35c2e50: Root35c2e50, tag slot 1 {
        0: V0(f0 0: Leaf<[u8; 32], 0>);
        1: V1();
    }
    root_35c2f50, size_35c2f50: Root35c2f50, tag slot 1 {
        0: V0(f0 0: Leaf<[u64; 4], 0>);
        1: V1();
    }
    root_364ca70, size_364ca70: Root364ca70, tag slot 3 {
        0: V0(f0 0: Leaf<[u8; 1], 0>);
        1: V1(f0 1: Leaf<[u64; 1], 1>, f1 2: Leaf<[u8; 1], 2>);
    }
    root_3714e60, size_3714e60: Root3714e60, tag slot 92 {
        0: V0(f0 0: Leaf<[u8; 0], 0>);
        1: V1(f0 1: Leaf<[u64; 11], 1>);
        2: V2(f0 2: Leaf<[u64; 4], 2>);
        3: V3(f0 3: Leaf<[u64; 4], 3>);
        4: V4(f0 4: Leaf<[u64; 4], 4>);
        5: V5(f0 5: Leaf<[u8; 0], 5>);
        6: V6(f0 6: Leaf<[u64; 3], 6>);
        7: V7(f0 7: Leaf<[u64; 10], 7>);
        8: V8(f0 8: Leaf<[u64; 4], 8>);
        9: V9(f0 9: Leaf<[u64; 6], 9>);
        10: V10(f0 10: Leaf<[u64; 9], 10>);
        11: V11(f0 11: Leaf<[u64; 8], 11>);
        12: V12(f0 12: Leaf<[u64; 11], 12>);
        13: V13(f0 13: Leaf<[u64; 6], 13>);
        14: V14(f0 14: Leaf<[u64; 11], 14>);
        15: V15(f0 15: Leaf<[u64; 3], 15>);
        16: V16(f0 16: Leaf<[u64; 25], 16>);
        17: V17(f0 17: Leaf<[u64; 13], 17>);
        18: V18(f0 18: Leaf<[u64; 2], 18>);
        19: V19(f0 19: Leaf<[u64; 3], 19>);
        20: V20(f0 20: Leaf<Head<Word134, [u64; 29]>, 20>);
        21: V21(f0 21: Leaf<[u64; 22], 21>);
        22: V22(f0 22: Leaf<[u64; 3], 22>);
        23: V23(f0 23: Leaf<[u8; 21], 23>);
        24: V24(f0 24: Leaf<[u64; 14], 24>);
        25: V25(f0 25: Leaf<[u64; 13], 25>);
        26: V26(f0 26: Leaf<[u64; 3], 26>);
        27: V27(f0 27: Leaf<[u64; 13], 27>);
        28: V28(f0 28: Leaf<[u8; 1], 28>);
        29: V29(f0 29: Leaf<[u64; 15], 29>);
        30: V30(f0 30: Leaf<[u64; 13], 30>);
        31: V31(f0 31: Leaf<[u64; 6], 31>);
        32: V32(f0 32: Leaf<[u64; 4], 32>);
        33: V33(f0 33: Leaf<[u64; 9], 33>);
        34: V34(f0 34: Leaf<[u64; 9], 34>);
        35: V35(f0 35: Leaf<[u64; 2], 35>);
        36: V36(f0 36: Leaf<[u64; 10], 36>);
        37: V37(f0 37: Leaf<[u64; 2], 37>);
        38: V38(f0 38: Leaf<[u64; 4], 38>);
        39: V39(f0 39: Leaf<[u32; 3], 39>);
        40: V40(f0 40: Leaf<[u64; 12], 40>);
        41: V41(f0 41: Leaf<[u64; 16], 41>);
        42: V42(f0 42: Leaf<[u64; 4], 42>);
        43: V43(f0 43: Leaf<[u8; 22], 43>);
        44: V44(f0 44: Leaf<[u64; 4], 44>);
        45: V45(f0 45: Leaf<[u64; 12], 45>);
        46: V46(f0 46: Leaf<[u64; 4], 46>);
        47: V47(f0 47: Leaf<[u64; 11], 47>);
        48: V48(f0 48: Leaf<[u64; 12], 48>);
        49: V49(f0 49: Leaf<[u64; 12], 49>);
        50: V50(f0 50: Leaf<[u64; 10], 50>);
        51: V51(f0 51: Leaf<[u64; 9], 51>);
        52: V52(f0 52: Leaf<[u64; 13], 52>);
        53: V53(f0 53: Leaf<[u64; 9], 53>);
        54: V54(f0 54: Leaf<[u64; 11], 54>);
        55: V55(f0 55: Leaf<[u64; 12], 55>);
        56: V56(f0 56: Leaf<[u64; 4], 56>);
        57: V57(f0 57: Leaf<[u64; 5], 57>);
        58: V58(f0 58: Leaf<[u64; 4], 58>);
        59: V59(f0 59: Leaf<[u64; 2], 59>);
        60: V60(f0 60: Leaf<[u32; 9], 60>);
        61: V61(f0 61: Leaf<[u64; 7], 61>);
        62: V62(f0 62: Leaf<[u64; 7], 62>);
        63: V63(f0 63: Leaf<[u64; 6], 63>);
        64: V64(f0 64: Leaf<[u8; 0], 64>);
        65: V65(f0 65: Leaf<[u8; 1], 65>);
        66: V66(f0 66: Leaf<[u64; 4], 66>);
        67: V67(f0 67: Leaf<[u64; 3], 67>);
        68: V68(f0 68: Leaf<[u64; 20], 68>);
        69: V69(f0 69: Leaf<[u64; 24], 69>);
        70: V70(f0 70: Leaf<[u64; 4], 70>);
        71: V71(f0 71: Leaf<[u64; 12], 71>);
        72: V72(f0 72: Leaf<[u8; 0], 72>);
        73: V73(f0 73: Leaf<[u64; 8], 73>);
        74: V74(f0 74: Leaf<[u64; 5], 74>);
        75: V75(f0 75: Leaf<[u64; 23], 75>);
        76: V76(f0 76: Leaf<[u64; 8], 76>);
        77: V77(f0 77: Leaf<[u64; 8], 77>);
        78: V78(f0 78: Leaf<[u8; 1], 78>);
        79: V79(f0 79: Leaf<[u64; 5], 79>);
        80: V80(f0 80: Leaf<[u64; 6], 80>);
        81: V81(f0 81: Leaf<[u64; 19], 81>);
        82: V82(f0 82: Leaf<[u64; 5], 82>);
        83: V83(f0 83: Leaf<[u64; 12], 83>);
        84: V84(f0 84: Leaf<[u64; 2], 84>);
        85: V85(f0 85: Leaf<[u64; 8], 85>);
        86: V86(f0 86: Leaf<[u64; 14], 86>);
        87: V87(f0 87: Leaf<[u64; 14], 87>);
        88: V88(f0 88: Leaf<[u64; 3], 88>);
        89: V89(f0 89: Leaf<[u64; 11], 89>);
        90: V90(f0 90: Leaf<[u64; 25], 90>);
        91: V91(f0 91: Leaf<[u64; 1], 91>);
    }
    root_37bac60, size_37bac60: Root37bac60, tag slot 38 {
        0: V0(f0 0: Leaf<Head<WideBool, [u64; 1]>, 0>, f1 1: Leaf<Head<NonZeroU64, [u64; 6]>, 1>, f2 2: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f3 3: Leaf<[u64; 7], 3>);
        1: V1(f0 4: Leaf<Head<WideBool, [u64; 1]>, 0>, f1 5: Leaf<Head<NonZeroU64, [u64; 6]>, 4>, f2 6: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f3 7: Leaf<[u64; 7], 3>);
        2: V2(f0 8: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f1 9: Leaf<[u64; 4], 5>, f2 10: Leaf<Head<NonZeroU64, [u64; 2]>, 6>, f3 11: Leaf<[u64; 4], 5>);
        3: V3(f0 12: Leaf<Head<NonZeroU64, [u64; 2]>, 7>, f1 13: Leaf<[u8; 1], 8>);
        4: V4(f0 14: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f1 15: Leaf<Head<NonZeroU64, [u64; 5]>, 9>);
        5: V5(f0 16: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f1 17: Leaf<[u8; 20], 10>);
        6: V6(f0 18: Leaf<[u64; 4], 11>);
        7: V7(f0 19: Leaf<[u64; 4], 12>);
        8: V8(f0 20: Leaf<[u64; 4], 5>);
        9: V9(f0 21: Leaf<[u64; 4], 5>);
        10: V10(f0 22: Leaf<[u64; 4], 5>);
        11: V11(f0 23: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f1 24: Leaf<Head<NonZeroU64, [u64; 2]>, 13>);
        12: V12(f0 25: Leaf<[u64; 4], 14>);
        13: V13(f0 26: Leaf<[u64; 4], 15>);
        14: V14(f0 27: Leaf<Head<NonZeroU64, [u64; 2]>, 2>);
        15: V15(f0 28: Leaf<Head<NonZeroU64, [u64; 2]>, 7>, f1 29: Leaf<Head<NonZeroU64, [u64; 2]>, 16>, f2 30: Leaf<Head<NonZeroU64, [u64; 2]>, 17>, f3 31: Leaf<[u64; 3], 18>, f4 32: Leaf<Head<NonZeroU64, [u64; 2]>, 19>);
        16: V16(f0 33: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f1 34: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f2 35: Leaf<Head<NonZeroU64, [u64; 6]>, 20>);
        17: V17(f0 36: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f1 37: Leaf<[u64; 14], 21>);
    }
    root_37bd740, size_37bd740: Root37bd740, tag slot 3 {
        0: V0(f0 0: Leaf<[u8; 20], 0>, f1 1: Leaf<Head<Vec7, [u64; 8]>, 1>);
        1: V1(f0 2: Leaf<[u64; 4], 2>);
    }
    root_37bdfe0, size_37bdfe0: Root37bdfe0, tag slot 8 {
        0: V0(f0 0: Leaf<[u8; 1], 0>);
        1: V1(f0 1: Leaf<[u8; 1], 0>);
        2: V2(f0 2: Leaf<[u8; 1], 0>);
        3: V3(f0 3: Leaf<[u64; 4], 1>);
        4: V4(f0 4: Leaf<[u64; 3], 2>);
        5: V5(f0 5: Leaf<Head<Vec<u8>, [u64; 8]>, 3>);
        6: V6(f0 6: Leaf<[u8; 20], 4>, f1 7: Leaf<[u64; 3], 5>);
    }
    root_3918670, size_3918670: Root3918670, tag slot 2 {
        0: V0(f0 0: Leaf<[u64; 25], 0>);
        1: V1(f0 1: Leaf<Head<Word2, [u64; 26]>, 1>);
    }
    root_392b690, size_392b690: Root392b690, tag slot 2 {
        0: V0(f0 0: Leaf<[u64; 1], 0>);
        1: V1(f0 1: Leaf<[u64; 1], 1>);
    }
    root_3b69fd0, size_3b69fd0: Root3b69fd0, tag slot 34 {
        0: V0(f0 0: Leaf<Head<NonZeroU64, [u64; 3]>, 0>);
        1: V1(f0 1: Leaf<Head<NonZeroU64, [u64; 3]>, 0>, f1 2: Leaf<[u64; 1], 1>, f2 3: Leaf<Head<NonZeroU64, [u64; 2]>, 2>);
        2: V2(f0 4: Leaf<[u64; 1], 3>, f1 5: Leaf<Head<NonZeroU64, [u64; 2]>, 4>, f2 6: Leaf<Head<NonZeroU64, [u64; 2]>, 5>, f3 7: Leaf<Head<NonZeroU64, [u64; 2]>, 6>);
        3: V3(f0 8: Leaf<[u64; 1], 3>, f1 9: Leaf<Head<NonZeroU64, [u64; 2]>, 7>, f2 10: Leaf<[u8; 1], 8>);
        4: V4(f0 11: Leaf<[u64; 2], 9>);
        5: V5(f0 12: Leaf<[u64; 1], 10>, f1 13: Leaf<Head<NonZeroU64, [u64; 2]>, 11>, f2 14: Leaf<Head<NonZeroU64, [u64; 2]>, 11>, f3 15: Leaf<[u64; 1], 10>, f4 16: Leaf<Head<WideBool, [u64; 1]>, 12>);
        6: V6(f0 17: Leaf<[u64; 1], 3>, f1 18: Leaf<[u8; 20], 13>, f2 19: Leaf<[u8; 1], 14>);
        7: V7(f0 20: Leaf<[u64; 1], 3>, f1 21: Leaf<Head<NonZeroU64, [u64; 2]>, 7>);
        8: V8(f0 22: Leaf<[u64; 1], 3>, f1 23: Leaf<Head<Vec<u8>, [u64; 9]>, 15>);
        9: V9(f0 24: Leaf<[u64; 1], 3>, f1 25: Leaf<Head<NonZeroU64, [u64; 2]>, 7>);
        10: V10(f0 26: Leaf<Head<NonZeroU64, [u64; 2]>, 7>);
        11: V11(f0 27: Leaf<[u64; 1], 3>);
        12: V12(f0 28: Leaf<[u64; 1], 3>, f1 29: Leaf<[u8; 20], 16>, f2 30: Leaf<[u8; 1], 8>);
        13: V13(f0 31: Leaf<[u64; 1], 3>);
        14: V14(f0 32: Leaf<[u64; 1], 3>);
        15: V15(f0 33: Leaf<[u64; 1], 3>);
    }
    root_3b6a5b0, size_3b6a5b0: Root3b6a5b0, tag slot 9 {
        0: V0(f0 0: Leaf<[u64; 1], 0>, f1 1: Leaf<Vec<u8>, 1>);
        1: V1(f0 2: Leaf<[u64; 1], 0>, f1 3: Leaf<Head<NonZeroU64, [u64; 2]>, 2>);
        2: V2(f0 4: Leaf<[u64; 1], 3>, f1 5: Leaf<Head<NonZeroU64, [u64; 2]>, 2>);
        3: V3(f0 6: Leaf<[u64; 1], 3>, f1 7: Leaf<[u64; 1], 0>, f2 8: Leaf<Vec<u8>, 1>);
    }
    root_3d2e2d0, size_3d2e2d0: Root3d2e2d0, tag slot 2 {
        0: V0(f0 0: Leaf<[u8; 32], 0>);
        1: V1(f0 1: Leaf<[u8; 20], 1>);
    }
    root_4303c20, size_4303c20: Root4303c20, tag slot 2 {
        0: V0(f0 0: Leaf<[u64; 1], 0>);
        1: V1(f0 1: Leaf<[u8; 16], 1>);
    }
    root_43040b0, size_43040b0: Root43040b0, tag slot 1 {
        0: V0();
        1: V1();
        2: V2();
        3: V3(f0 0: Leaf<[u32; 1], 0>);
    }
    root_4305e80, size_4305e80: Root4305e80, tag slot 2 {
        0: V0(f0 0: u64);
        1: V1(f0 1: Leaf<Head<Word2, [u64; 33]>, 0>);
    }
    root_4307a90, size_4307a90: Root4307a90, tag slot 3 {
        0: V0(f0 0: Leaf<[u32; 1], 0>);
        1: V1(f0 1: Leaf<[u32; 1], 0>, f1 2: Leaf<[u64; 1], 1>);
    }
    root_43d10f0, size_43d10f0: Root43d10f0, tag slot 18 {
        0: V0(f0 0: Leaf<Head<NonZeroU64, [u64; 12]>, 0>);
        1: V1(f0 1: Leaf<[u64; 16], 1>);
        2: V2(f0 2: Leaf<[u64; 19], 2>);
        3: V3(f0 3: Leaf<[u64; 10], 3>);
        4: V4(f0 4: Leaf<[u64; 1], 4>, f1 5: Leaf<Head<NonZeroU64, [u64; 2]>, 5>);
        5: V5(f0 6: Leaf<[u64; 1], 6>, f1 7: Leaf<Head<NonZeroU64, [u64; 12]>, 0>);
        6: V6(f0 8: Leaf<[u64; 1], 6>, f1 9: Leaf<Head<NonZeroU64, [u64; 2]>, 5>);
        7: V7(f0 10: Leaf<[u64; 19], 7>);
        8: V8(f0 11: Leaf<Head<Vec<u8>, [u64; 19]>, 8>);
        9: V9(f0 12: Leaf<[u64; 10], 9>);
        10: V10(f0 13: Leaf<[u64; 10], 9>, f1 14: Leaf<[u64; 3], 10>);
        11: V11(f0 15: Leaf<[u64; 1], 6>, f1 16: Leaf<Head<NonZeroU64, [u64; 6]>, 11>);
        12: V12(f0 17: Leaf<[u64; 3], 12>);
    }
    root_43d29f0, size_43d29f0: Root43d29f0, tag slot 2 {
        0: V0(f0 0: Leaf<Head<Vec<u8>, [u64; 3]>, 0>);
        1: V1();
        2: V2(f0 1: Leaf<[u64; 3], 1>);
    }
    root_4436c80, size_4436c80: Root4436c80, tag slot 1 {
        0: V0(f0 0: Leaf<Vec<u8>, 0>);
        1: V1();
    }
    root_44e7700, size_44e7700: Root44e7700, tag slot 10 {
        0: V0(f0 0: Leaf<[u64; 4], 0>, f1 1: Leaf<[u64; 4], 1>, f2 2: Leaf<[u64; 2], 2>, f3 3: Leaf<[u64; 3], 3>);
        1: V1(f0 4: Leaf<[u64; 6], 4>, f1 5: Leaf<[u64; 1], 5>, f2 6: Leaf<Head<NonZeroU64, [u64; 4]>, 6>, f3 7: Leaf<Head<Vec<u8>, [u64; 6]>, 7>, f4 8: Leaf<Head<WideBool, [u64; 7]>, 8>, f5 9: Leaf<Head<Vec1, [u64; 6]>, 9>);
    }
    root_44e84b0, size_44e84b0: Root44e84b0, tag slot 2 {
        0: V0();
        1: V1(f0 0: Leaf<[u64; 1], 0>, f1 1: Leaf<[u64; 1], 0>);
    }
    root_44e9a00, size_44e9a00: Root44e9a00, tag slot 1 {
        0: V0();
        1: V1();
        2: V2(f0 0: Leaf<[u64; 3], 0>);
    }
    root_44e9cb0, size_44e9cb0: Root44e9cb0, tag slot 2 {
        0: V0(f0 0: Leaf<[u8; 1], 0>);
        1: V1(f0 1: Leaf<Head<[u64; 1], Head<u8, bool>>, 1>);
    }
    root_44ea980, size_44ea980: Root44ea980, tag slot 1 {
        0: V0();
        1: V1();
        2: V2();
        3: V3();
        4: V4();
        5: V5();
        6: V6();
        7: V7();
        8: V8();
        9: V9(f0 0: Leaf<[u64; 1], 0>);
        10: V10();
    }
    root_44ec890, size_44ec890: Root44ec890, tag slot 1 {
        0: V0(f0 0: Leaf<[u8; 1], 0>);
    }
    root_44f3140, size_44f3140: Root44f3140, tag slot 1 {
        0: V0();
        1: V1();
        2: V2();
        3: V3();
        4: V4();
        5: V5();
        6: V6();
        7: V7();
        8: V8();
        9: V9();
        10: V10();
        11: V11();
        12: V12();
        13: V13();
        14: V14();
        15: V15(f0 0: Leaf<Byte8, 0>);
    }
    root_44f51a0, size_44f51a0: Root44f51a0, tag slot 10 {
        0: V0(f0 0: Leaf<Head<Vec<u8>, [u64; 8]>, 0>, f1 1: Leaf<[u8; 1], 1>, f2 2: Leaf<[u64; 1], 2>);
        1: V1(f0 3: Leaf<[u8; 5], 3>, f1 4: Leaf<[u64; 3], 4>, f2 5: Leaf<[u64; 3], 5>, f3 6: Leaf<[u8; 1], 1>, f4 7: Leaf<bool, 6>, f5 8: Leaf<[u64; 2], 7>, f6 9: Leaf<[u8; 21], 8>);
        2: V2();
    }
    root_459c210, size_459c210: Root459c210, tag slot 2 {
        0: V0(f0 0: Leaf<[u64; 3], 0>);
        1: V1(f0 1: Leaf<[u64; 3], 1>);
    }
    root_459d000, size_459d000: Root459d000, tag slot 15 {
        0: V0(f0 0: Leaf<[u64; 3], 0>);
        1: V1(f0 1: Leaf<[u8; 20], 1>, f1 2: Leaf<bool, 2>);
        2: V2(f0 3: Leaf<[u64; 3], 3>, f1 4: Leaf<[u8; 20], 1>);
        3: V3(f0 5: Leaf<[u64; 3], 4>, f1 6: Leaf<bool, 2>);
        4: V4(f0 7: Leaf<[u64; 3], 0>, f1 8: Leaf<bool, 2>);
        5: V5(f0 9: Leaf<Head<Vec13, [u64; 19]>, 5>);
        6: V6(f0 10: Leaf<[u64; 1], 6>, f1 11: Leaf<[u8; 20], 1>, f2 12: Leaf<[u8; 20], 1>, f3 13: Leaf<[u8; 20], 7>, f4 14: Leaf<[u8; 20], 7>);
    }
    root_45a45a0, size_45a45a0: Root45a45a0, tag slot 2 {
        0: V0();
        1: V1(f0 0: Leaf<[u64; 1], 0>, f1 1: Leaf<Head<Word2, [u64; 4]>, 1>);
    }
    root_4671400, size_4671400: Root4671400, tag slot 1 {
        0: V0(f0 0: Leaf<[u64; 1], 0>);
        1: V1();
        2: V2();
    }
    root_46f4cc0, size_46f4cc0: Root46f4cc0, tag slot 38 {
        0: V0(f0 0: Leaf<[u8; 1], 0>);
        1: V1(f0 1: Leaf<[u64; 1], 1>, f1 2: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f2 3: Leaf<Head<NonZeroU64, [u64; 11]>, 3>, f3 4: Leaf<Head<Word2, [u64; 1]>, 4>, f4 5: Leaf<Head<Word2, [u64; 1]>, 4>, f5 6: Leaf<Head<Word2, [u64; 1]>, 4>, f6 7: Leaf<Head<Word2, [u64; 1]>, 4>, f7 8: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f8 9: Leaf<Head<NonZeroU64, [u64; 2]>, 2>);
        2: V2(f0 10: Leaf<[u64; 3], 5>);
        3: V3(f0 11: Leaf<[u64; 1], 1>, f1 12: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f2 13: Leaf<Head<NonZeroU64, [u64; 2]>, 2>, f3 14: Leaf<Head<Word2, [u64; 1]>, 4>);
        4: V4(f0 15: Leaf<[u8; 1], 0>);
        5: V5(f0 16: Leaf<[u8; 1], 0>);
        6: V6(f0 17: Leaf<[u8; 1], 0>);
        7: V7(f0 18: Leaf<[u64; 3], 6>);
        8: V8(f0 19: Leaf<[u8; 20], 7>, f1 20: Leaf<[u64; 5], 8>);
        9: V9(f0 21: Leaf<[u8; 1], 0>);
        10: V10(f0 22: Leaf<[u8; 1], 0>);
        11: V11(f0 23: Leaf<[u64; 1], 9>);
        12: V12(f0 24: Leaf<[u64; 1], 9>);
        13: V13(f0 25: Leaf<[u64; 1], 10>);
        14: V14(f0 26: Leaf<[u64; 2], 11>, f1 27: Leaf<[u64; 2], 11>, f2 28: Leaf<[u64; 1], 12>, f3 29: Leaf<[u64; 2], 11>, f4 30: Leaf<[u64; 1], 12>, f5 31: Leaf<[u64; 2], 11>, f6 32: Leaf<[u64; 1], 12>);
        15: V15(f0 33: Leaf<[u64; 1], 9>);
        16: V16(f0 34: Leaf<[u64; 1], 1>, f1 35: Leaf<[u64; 1], 9>);
        17: V17(f0 36: Leaf<[u64; 1], 1>, f1 37: Leaf<[u8; 1], 0>);
    }
    root_4713a30, size_4713a30: Root4713a30, tag slot 2 {
        0: V0();
        1: V1();
        2: V2(f0 0: Leaf<[u8; 20], 0>, f1 1: Leaf<[u32; 3], 1>);
    }
    root_47151c0, size_47151c0: Root47151c0, tag slot 1 {
        0: V0();
        1: V1();
        2: V2();
        3: V3(f0 0: Leaf<[u64; 1], 0>);
    }
    root_4715460, size_4715460: Root4715460, tag slot 3 {
        0: V0(f0 0: Leaf<[u8; 20], 0>);
        1: V1(f0 1: Leaf<[u8; 20], 0>);
        2: V2(f0 2: Leaf<[u8; 20], 0>);
    }
    root_47188a0, size_47188a0: Root47188a0, tag slot 2 {
        0: V0(f0 0: Leaf<Head<Vec2, [u64; 1]>, 0>);
        1: V1(f0 1: Leaf<[u32; 1], 1>);
    }
    root_4719400, size_4719400: Root4719400, tag slot 1 {
        0: V0();
        1: V1(f0 0: Leaf<Head<Word2, [u64; 4]>, 0>);
    }
    root_4719570, size_4719570: Root4719570, tag slot 155 {
        0: V0(f0 0: Leaf<[u64; 3], 0>);
        1: V1(f0 1: Leaf<[u64; 1], 1>);
        2: V2(f0 2: Leaf<[u64; 4], 2>);
        3: V3(f0 3: Leaf<Head<NonZeroU64, [u64; 2]>, 3>);
        4: V4(f0 4: Leaf<[u64; 1], 1>);
        5: V5(f0 5: Leaf<Head<NonZeroU64, [u64; 2]>, 3>);
        6: V6(f0 6: Leaf<[u64; 6], 4>);
        7: V7(f0 7: Leaf<[u64; 4], 5>);
        8: V8(f0 8: Leaf<[u64; 4], 6>);
        9: V9(f0 9: Leaf<bool, 7>);
        10: V10(f0 10: Leaf<[u64; 3], 8>);
        11: V11(f0 11: Leaf<[u64; 1], 1>);
        12: V12(f0 12: Leaf<[u64; 4], 9>);
        13: V13(f0 13: Leaf<[u64; 1], 10>);
        14: V14(f0 14: Leaf<[u64; 4], 9>);
        15: V15(f0 15: Leaf<[u64; 1], 1>);
        16: V16(f0 16: Leaf<[u64; 4], 11>);
        17: V17(f0 17: Leaf<[u64; 4], 12>);
        18: V18();
        19: V19(f0 18: Leaf<[u64; 4], 13>);
        20: V20(f0 19: Leaf<[u64; 4], 13>);
        21: V21(f0 20: Leaf<[u64; 4], 13>);
        22: V22(f0 21: Leaf<[u64; 3], 14>);
        23: V23(f0 22: Leaf<bool, 7>);
        24: V24(f0 23: Leaf<Head<NonZeroU64, [u64; 2]>, 3>);
        25: V25(f0 24: Leaf<[u8; 20], 15>, f1 25: Leaf<bool, 7>);
        26: V26(f0 26: Leaf<[u8; 20], 15>, f1 27: Leaf<[u32; 2], 16>);
        27: V27(f0 28: Leaf<[u8; 20], 15>, f1 29: Leaf<bool, 7>);
        28: V28(f0 30: Leaf<[u8; 20], 15>, f1 31: Leaf<bool, 7>);
        29: V29(f0 32: Leaf<bool, 7>);
        30: V30(f0 33: Leaf<[u8; 1], 17>, f1 34: Leaf<[u64; 5], 18>);
        31: V31(f0 35: Leaf<[u64; 1], 1>);
        32: V32(f0 36: Leaf<[u64; 13], 19>);
        33: V33(f0 37: Leaf<[u32; 1], 20>, f1 38: Leaf<bool, 7>);
        34: V34(f0 39: Leaf<[u64; 7], 21>);
        35: V35(f0 40: Leaf<[u64; 3], 22>, f1 41: Leaf<[u64; 2], 23>, f2 42: Leaf<[u8; 20], 15>);
        36: V36(f0 43: Leaf<[u64; 1], 24>, f1 44: Leaf<Head<NonZeroU64, [u64; 2]>, 25>, f2 45: Leaf<Head<NonZeroU64, [u64; 2]>, 25>);
        37: V37(f0 46: Leaf<[u8; 20], 26>, f1 47: Leaf<bool, 7>);
        38: V38(f0 48: Leaf<[u64; 1], 27>, f1 49: Leaf<[u64; 1], 27>);
        39: V39(f0 50: Leaf<[u64; 13], 28>, f1 51: Leaf<[u8; 20], 29>);
        40: V40();
        41: V41(f0 52: Leaf<[u64; 2], 23>);
        42: V42(f0 53: Leaf<[u64; 1], 1>, f1 54: Leaf<Head<NonZeroU64, [u64; 2]>, 3>, f2 55: Leaf<Head<NonZeroU64, [u64; 2]>, 3>);
        43: V43(f0 56: Leaf<[u8; 20], 30>);
        44: V44(f0 57: Leaf<[u64; 1], 31>);
        45: V45(f0 58: Leaf<[u64; 1], 24>);
        46: V46(f0 59: Leaf<[u64; 1], 1>);
        47: V47(f0 60: Leaf<bool, 7>);
        48: V48(f0 61: Leaf<[u8; 20], 29>, f1 62: Leaf<bool, 7>);
        49: V49(f0 63: Leaf<[u8; 4], 32>, f1 64: Leaf<bool, 7>);
        50: V50(f0 65: Leaf<[u64; 1], 10>);
        51: V51(f0 66: Leaf<[u64; 1], 1>);
        52: V52(f0 67: Leaf<[u64; 3], 33>, f1 68: Leaf<[u64; 2], 34>);
        53: V53(f0 69: Leaf<bool, 7>);
        54: V54(f0 70: Leaf<[u64; 3], 35>);
        55: V55(f0 71: Leaf<bool, 7>, f1 72: Leaf<[u64; 1], 10>);
        56: V56(f0 73: Leaf<[u8; 20], 36>, f1 74: Leaf<bool, 7>);
        57: V57(f0 75: Leaf<bool, 7>);
        58: V58(f0 76: Leaf<[u8; 1], 37>);
        59: V59(f0 77: Leaf<[u64; 1], 31>);
        60: V60(f0 78: Leaf<[u64; 1], 31>);
        61: V61(f0 79: Leaf<[u64; 1], 24>, f1 80: Leaf<bool, 7>);
        62: V62(f0 81: Leaf<bool, 7>);
        63: V63(f0 82: Leaf<bool, 7>);
        64: V64(f0 83: Leaf<[u64; 3], 38>, f1 84: Leaf<[u64; 1], 1>, f2 85: Leaf<[u64; 1], 1>);
        65: V65(f0 86: Leaf<[u64; 3], 38>, f1 87: Leaf<[u64; 1], 1>);
        66: V66(f0 88: Leaf<[u64; 3], 38>, f1 89: Leaf<[u64; 1], 1>);
        67: V67(f0 90: Leaf<[u64; 3], 38>, f1 91: Leaf<[u64; 1], 10>);
        68: V68(f0 92: Leaf<[u64; 3], 38>, f1 93: Leaf<[u64; 1], 31>);
        69: V69(f0 94: Leaf<bool, 7>);
        70: V70(f0 95: Leaf<[u64; 4], 39>);
        71: V71(f0 96: Leaf<[u64; 4], 39>);
        72: V72(f0 97: Leaf<[u8; 1], 40>, f1 98: Leaf<[u64; 1], 1>, f2 99: Leaf<bool, 7>);
        73: V73(f0 100: Leaf<bool, 7>);
        74: V74(f0 101: Leaf<bool, 7>);
        75: V75(f0 102: Leaf<[u64; 4], 41>);
        76: V76(f0 103: Leaf<bool, 7>);
        77: V77(f0 104: Leaf<Head<Word20, [u64; 29]>, 42>);
        78: V78(f0 105: Leaf<bool, 7>);
        79: V79();
        80: V80(f0 106: Leaf<[u8; 1], 43>, f1 107: Leaf<[u64; 3], 35>, f2 108: Leaf<[u64; 3], 44>, f3 109: Leaf<[u64; 2], 23>);
        81: V81(f0 110: Leaf<Head<NonZeroU64, [u64; 2]>, 3>);
        82: V82(f0 111: Leaf<[u8; 1], 45>);
        83: V83(f0 112: Leaf<bool, 7>);
        84: V84(f0 113: Leaf<[u64; 22], 46>);
        85: V85(f0 114: Leaf<Head<NonZeroU64, [u64; 2]>, 3>);
        86: V86(f0 115: Leaf<[u64; 6], 47>);
        87: V87(f0 116: Leaf<[u64; 21], 48>);
        88: V88(f0 117: Leaf<[u64; 1], 31>);
        89: V89(f0 118: Leaf<Head<NonZeroU64, [u64; 5]>, 49>, f1 119: Leaf<[u64; 4], 50>, f2 120: Leaf<[u64; 4], 51>);
        90: V90(f0 121: Leaf<[u64; 2], 23>, f1 122: Leaf<[u64; 2], 23>, f2 123: Leaf<[u64; 2], 23>, f3 124: Leaf<[u64; 2], 23>, f4 125: Leaf<[u64; 2], 23>, f5 126: Leaf<[u64; 2], 23>, f6 127: Leaf<[u64; 2], 23>, f7 128: Leaf<[u8; 1], 52>);
        91: V91(f0 129: Leaf<bool, 7>);
        92: V92(f0 130: Leaf<[u64; 4], 12>);
        93: V93(f0 131: Leaf<[u8; 1], 53>, f1 132: Leaf<Head<NonZeroU64, [u64; 2]>, 3>, f2 133: Leaf<Head<NonZeroU64, [u64; 2]>, 3>);
        94: V94(f0 134: Leaf<[u64; 22], 54>);
        95: V95(f0 135: Leaf<Head<NonZeroU64, [u64; 2]>, 3>);
        96: V96(f0 136: Leaf<[u64; 3], 35>, f1 137: Leaf<[u64; 3], 35>);
        97: V97(f0 138: Leaf<[u64; 3], 55>);
        98: V98(f0 139: Leaf<[u64; 3], 55>);
        99: V99(f0 140: Leaf<[u64; 3], 56>);
        100: V100(f0 141: Leaf<[u64; 4], 57>);
        101: V101(f0 142: Leaf<[u64; 3], 35>);
        102: V102(f0 143: Leaf<[u64; 4], 58>);
        103: V103(f0 144: Leaf<bool, 7>);
        104: V104(f0 145: Leaf<[u64; 2], 59>);
        105: V105(f0 146: Leaf<[u64; 1], 24>, f1 147: Leaf<bool, 7>);
        106: V106(f0 148: Leaf<[u64; 2], 60>);
        107: V107(f0 149: Leaf<[u64; 2], 34>);
        108: V108(f0 150: Leaf<[u64; 1], 10>);
        109: V109(f0 151: Leaf<[u64; 4], 58>);
        110: V110(f0 152: Leaf<[u64; 2], 61>);
        111: V111(f0 153: Leaf<bool, 7>);
        112: V112(f0 154: Leaf<bool, 7>);
        113: V113();
    }
    root_471b7f0, size_471b7f0: Root471b7f0, tag slot 2 {
        0: V0(f0 0: Leaf<Head<Word3, [u64; 5]>, 0>);
        1: V1(f0 1: Leaf<[u64; 1], 1>);
    }
    root_472e500, size_472e500: Root472e500, tag slot 4 {
        0: V0(f0 0: Leaf<[u8; 20], 0>);
        1: V1(f0 1: Leaf<[u8; 1], 1>);
        2: V2(f0 2: Leaf<Head<Vec1, [u64; 1]>, 2>);
        3: V3();
        4: V4();
        5: V5(f0 3: Leaf<[u8; 1], 1>);
    }
}

#[cfg(small_payload)]
enums! {
    root_plain2, size_plain2: Plain2, tag slot 0 {
        0: V0();
        1: V1();
    }
    root_only, size_only: Only, tag slot 1 {
        0: V0(f0 0: Far<[u8; 4]>);
    }
    root_wordlarge, size_wordlarge: Wordlarge, tag slot 2 {
        0: V0(f0 0: u64);
        1: V1(f0 1: Near<Head<Word2, [u64; 33]>, 1>);
    }
    root_listlarge, size_listlarge: Listlarge, tag slot 2 {
        0: V0(f0 0: List<[u64; 1], 0, 2>);
        1: V1(f0 1: Near<Head<Word2, [u64; 26]>, 1>);
    }
    root_nearlarge, size_nearlarge: Nearlarge, tag slot 2 {
        0: V0(f0 0: Near<[u64; 1], 0>);
        1: V1(f0 1: Near<Head<Word2, [u64; 26]>, 1>);
    }
    root_farnear, size_farnear: Farnear, tag slot 2 {
        0: V0(f0 0: Far<[u64; 1]>);
        1: V1(f0 1: Near<[u64; 1], 1>);
    }
}

#[cfg(not(small_payload))]
structs! {
    root_word, size_word: One<Word>, 1 |x| [&[&x.0]];
    root_list3, size_list3: One<List<[u64; 4], 0, 3>>, 1 |x| [&[&x.0]];
    root_three, size_three: Three<Leaf<[u8; 1], 1>, Leaf<[u8; 1], 1>, Leaf<[u8; 20], 0>>, 3
        |x| [&[&x.2], &[&x.0], &[&x.1]];
    root_five, size_five: Five<Leaf<[u64; 9], 1>, Leaf<[u64; 5], 0>, Leaf<[u64; 1], 2>, u64, Leaf<[u64; 1], 3>>, 5
        |x| [&[&x.1], &[&x.0], &[&x.2], &[&x.3], &[&x.4]];
    root_array32, size_array32: [Leaf<[u64; 4], 0>; 3], 2
        |x| [&x.each_ref().map(|i| i as &dyn Visit), &[&(x.len() as u64)]];
    root_array24, size_array24: [Leaf<[u64; 3], 0>; 3], 2
        |x| [&x.each_ref().map(|i| i as &dyn Visit), &[&(x.len() as u64)]];
}

#[cfg(small_payload)]
structs! {
    root_blank, size_blank: Pair<Far<[u64; 1]>, NearBlank<[u8; 0], 0>>, 2 |x| [&[&x.0], &[&x.1]];
    root_swap, size_swap: Pair<BlankWord, Word>, 2 |x| [&[&x.1], &[&x.0]];
    root_list72, size_list72: Pair<Near<[u64; 4], 0>, List<[u64; 5], 1, 2>>, 2 |x| [&[&x.1], &[&x.0]];
    root_list272, size_list272: Pair<List<[u64; 30], 0, 2>, Near<[u64; 4], 1>>, 2 |x| [&[&x.0], &[&x.1]];
    root_inner, size_inner: Pair<Far<[u64; 1]>, Inner>, 2 |x| [&[&x.0], &[&x.1]];
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local!(static LOG: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) });

    #[unsafe(no_mangle)]
    fn visit_far(_: *const (), _: &mut Node) -> Status {
        unreachable!()
    }
    #[unsafe(no_mangle)]
    fn children_far(_: *const ()) -> Node {
        unreachable!()
    }
    /// Log the leaf ID of the enum models, and fail for ID 99.
    #[unsafe(no_mangle)]
    fn visit_near(_: *const (), id: usize, _: &mut Node) -> Status {
        seen(1000 + id as u64);
        if id == 99 { Err(Error::Unseen0) } else { Ok(()) }
    }
    #[unsafe(no_mangle)]
    fn children_near(_: *const (), _: usize) -> Node {
        make_leaf()
    }
    #[unsafe(no_mangle)]
    fn seen(item: u64) {
        LOG.with_borrow_mut(|log| log.push(item));
    }
    #[unsafe(no_mangle)]
    fn make_leaf() -> Node {
        Node::Children(Vec::new())
    }

    fn run(slots: usize, root: impl Fn(&mut Node) -> Status) -> (Status, Vec<u64>, Vec<usize>) {
        let mut out = empty(slots);
        let status = root(&mut out);
        let Node::Children(slots) = out else { panic!() };
        let filled = slots.iter().enumerate().filter(|(_, s)| s.is_some()).map(|(i, _)| i);
        (status, LOG.take(), filled.collect())
    }

    #[test]
    fn unit_variants_visit_their_index() {
        let root = |x| move |out: &mut Node| root_plain3(&x, out);
        assert_eq!(run(1, root(Plain3::V0())), (Ok(()), vec![0], vec![0]));
        assert_eq!(run(1, root(Plain3::V2())), (Ok(()), vec![2], vec![0]));
        assert_eq!(run(0, root(Plain3::V2())), (Err(Error::NoSlot), vec![], vec![]));
        // More slots than the tag needs are accepted and stay empty.
        assert_eq!(run(3, root(Plain3::V1())), (Ok(()), vec![1], vec![0]));
    }

    #[test]
    fn data_variants_own_their_slots() {
        let a = Root4307a90::V0(Leaf([1]));
        assert_eq!(run(4, |out| root_4307a90(&a, out)), (Ok(()), vec![1000, 0], vec![0, 3]));
        let b = Root4307a90::V1(Leaf([1]), Leaf([2]));
        assert_eq!(
            run(4, |out| root_4307a90(&b, out)),
            (Ok(()), vec![1000, 1001, 1], vec![1, 2, 3])
        );
        assert_eq!(
            run(3, |out| root_4307a90(&b, out)),
            (Err(Error::NoSlot), vec![1000, 1001], vec![1, 2])
        );
    }

    #[test]
    fn helper_stops_at_the_first_error() {
        let bad = Leaf::<u8, 99>(0);
        let root = |out: &mut Node| fields(out, [(1, &5u64), (0, &bad), (2, &7u64)]);
        assert_eq!(run(3, root), (Err(Error::Unseen0), vec![5, 1099], vec![0, 1]));
        assert_eq!(fields(&mut Node::Leaf(Box::default()), [(0, &5u64)]), Err(Error::NotChildren));
    }
}

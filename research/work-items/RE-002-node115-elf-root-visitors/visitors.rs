// Fields are in receiver order, followed by their visit order.

pub enum Node {
    Children(Vec<Node>),
    Leaf,
    Empty,
}

pub trait Visit {
    fn visit(&self, out: &mut Node) -> u8;
    fn children(&self) -> Node;
}

#[repr(C)]
pub struct Leaf<T, const ID: usize>(T);

unsafe extern "Rust" {
    safe fn leaf(id: usize, out: &mut Node) -> u8;
    safe fn empty(id: usize) -> Node;
    safe fn sink(out: &mut Node, parts: &[&[&dyn Visit]]) -> u8;
}

#[inline(never)]
fn group<const N: usize>(out: &mut Node, parts: &[&[&dyn Visit]; N]) -> u8 {
    sink(out, parts)
}

impl<T, const ID: usize> Visit for Leaf<T, ID> {
    fn visit(&self, out: &mut Node) -> u8 {
        leaf(ID, out)
    }
    fn children(&self) -> Node {
        empty(ID)
    }
}

macro_rules! row {
    ($name:ident, $size:literal, align($n:literal), { $($field:ident: $ty:ty),+ }, $($order:ident)+) => {
        pub mod $name {
            use super::*;
            #[repr(C, align($n))]
            pub struct Row { $(pub $field: $ty),+ }
            const _: () = assert!(size_of::<Row>() == $size);
            #[unsafe(no_mangle)]
            pub fn $name(row: &Row, out: &mut Node) -> u8 {
                group(out, &[$(&[&row.$order as &dyn Visit]),+])
            }
        }
    };
}

row!(visit_0, 72, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 4], 0>, f2: Leaf<[u8; 1], 1> }, f0 f1 f2);
row!(visit_1, 32, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u32; 3], 1>, f2: Leaf<[u32; 3], 1> }, f0 f1 f2);
row!(visit_2, 288, align(8), { f1: Leaf<[u64; 7], 1>, f2: Leaf<[u64; 9], 2>, f3: Leaf<[u64; 5], 3>, f0: Leaf<[u64; 8], 0>, f5: Leaf<[u64; 4], 5>, f6: Leaf<[u64; 1], 6>, f4: Leaf<[u64; 1], 4>, f7: Leaf<[u64; 1], 7> }, f0 f1 f2 f3 f4 f5 f6 f7);
row!(visit_3, 128, align(8), { f0: Leaf<[u64; 2], 0>, f1: Leaf<[u64; 2], 0>, f4: Leaf<[u64; 2], 0>, f3: Leaf<[u64; 4], 2>, f2: Leaf<[u64; 4], 1>, f5: Leaf<[u64; 2], 3> }, f0 f1 f2 f3 f4 f5);
row!(visit_4, 88, align(8), { f1: Leaf<[u64; 4], 1>, f2: Leaf<[u64; 4], 2>, f0: Leaf<[u64; 3], 0> }, f0 f1 f2);
row!(visit_5, 40, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 1], 1> }, f0 f1 f2);
row!(visit_6, 8, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u8; 0], 1> }, f0 f1);
row!(visit_7, 184, align(8), { f1: Leaf<[u64; 2], 1>, f3: Leaf<[u64; 7], 3>, f4: Leaf<[u64; 2], 4>, f6: Leaf<[u64; 7], 6>, f8: Leaf<[u64; 1], 8>, f0: Leaf<[u64; 1], 0>, f2: Leaf<[u8; 1], 2>, f5: Leaf<[u8; 17], 5>, f7: Leaf<[u8; 1], 7> }, f0 f1 f2 f3 f4 f5 f6 f7 f8);
row!(visit_8, 40, align(8), { f2: Leaf<[u64; 1], 2>, f0: Leaf<[u32; 3], 0>, f1: Leaf<[u8; 20], 1> }, f0 f1 f2);
row!(visit_9, 56, align(8), { f0: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 4], 2>, f1: Leaf<[u8; 0], 1> }, f0 f1 f2);
row!(visit_10, 16, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f2: Leaf<[u8; 0], 1> }, f0 f1 f2);
row!(visit_11, 184, align(8), { f0: Leaf<[u64; 9], 0>, f1: Leaf<[u64; 3], 1>, f3: Leaf<[u64; 4], 3>, f2: Leaf<[u64; 1], 2>, f4: Leaf<[u64; 1], 4>, f5: Leaf<[u8; 34], 5> }, f0 f1 f2 f3 f4 f5);
row!(visit_12, 72, align(8), { f0: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 4], 2>, f1: Leaf<[u64; 2], 1> }, f0 f1 f2);
row!(visit_13, 104, align(8), { f1: Leaf<[u64; 5], 1>, f2: Leaf<[u64; 1], 2>, f4: Leaf<[u64; 1], 4>, f5: Leaf<[u64; 1], 5>, f6: Leaf<[u64; 1], 2>, f3: Leaf<[u32; 3], 3>, f0: Leaf<[u8; 20], 0> }, f0 f1 f2 f3 f4 f5 f6);
row!(visit_14, 88, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 4], 1>, f2: Leaf<[u64; 4], 2> }, f0 f1 f2);
row!(visit_15, 88, align(8), { f1: Leaf<[u64; 2], 1>, f2: Leaf<[u64; 5], 2>, f3: Leaf<[u64; 1], 3>, f0: Leaf<[u8; 20], 0> }, f0 f1 f2 f3);
row!(visit_16, 40, align(8), { f2: Leaf<[u64; 1], 1>, f4: Leaf<[u64; 1], 3>, f5: Leaf<[u64; 1], 4>, f6: Leaf<[u64; 1], 5>, f0: Leaf<[u8; 1], 0>, f1: Leaf<[u8; 1], 0>, f3: Leaf<[u8; 1], 2> }, f0 f1 f2 f3 f4 f5 f6);
row!(visit_17, 96, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 3], 0>, f3: Leaf<[u64; 3], 0> }, f0 f1 f2 f3);
row!(visit_18, 16, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0> }, f0 f1);
row!(visit_19, 32, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u8; 1], 1> }, f0 f1);
row!(visit_20, 16, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 1> }, f0 f1);
row!(visit_21, 32, align(8), { f2: Leaf<[u64; 2], 1>, f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0> }, f0 f1 f2);
row!(visit_22, 72, align(8), { f1: Leaf<[u64; 4], 1>, f0: Leaf<[u64; 2], 0>, f3: Leaf<[u64; 2], 3>, f2: Leaf<[u8; 1], 2> }, f0 f1 f2 f3);
row!(visit_23, 64, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 4], 1> }, f0 f1);
row!(visit_24, 80, align(8), { f0: Leaf<[u64; 9], 0>, f1: Leaf<[u8; 1], 1> }, f0 f1);
row!(visit_25, 152, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 4], 1>, f2: Leaf<[u64; 7], 2>, f3: Leaf<[u64; 4], 3> }, f0 f1 f2 f3);
row!(visit_26, 24, align(8), { f1: Leaf<[u64; 1], 1>, f0: Leaf<[u32; 3], 0> }, f0 f1);
row!(visit_27, 56, align(8), { f0: Leaf<[u64; 4], 0>, f2: Leaf<[u64; 2], 2>, f1: Leaf<[u64; 1], 1> }, f0 f1 f2);
row!(visit_28, 64, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 4], 0> }, f0 f1);
row!(visit_29, 72, align(8), { f0: Leaf<[u64; 5], 0>, f1: Leaf<[u64; 4], 1> }, f0 f1);
row!(visit_30, 40, align(8), { f1: Leaf<[u64; 4], 1>, f0: Leaf<[u8; 1], 0> }, f0 f1);
row!(visit_31, 72, align(8), { f1: Leaf<[u64; 4], 1>, f0: Leaf<[u8; 33], 0> }, f0 f1);
row!(visit_32, 48, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 3], 1> }, f0 f1);
row!(visit_33, 128, align(8), { f0: Leaf<[u64; 4], 0>, f2: Leaf<[u64; 6], 2>, f4: Leaf<[u64; 1], 3>, f1: Leaf<[u64; 1], 1>, f3: Leaf<[u64; 1], 1>, f5: Leaf<[u64; 3], 4> }, f0 f1 f2 f3 f4 f5);
row!(visit_34, 48, align(8), { f1: Leaf<[u64; 4], 1>, f0: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 2> }, f0 f1 f2);
row!(visit_35, 48, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u32; 3], 1> }, f0 f1);
row!(visit_36, 2064, align(8), { f2: Leaf<[u8; 2048], 1>, f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0> }, f0 f1 f2);
row!(visit_37, 48, align(8), { f2: Leaf<[u64; 4], 2>, f1: Leaf<[u64; 1], 1>, f0: Leaf<[u8; 1], 0> }, f0 f1 f2);
row!(visit_38, 176, align(8), { f1: Leaf<[u64; 6], 1>, f6: Leaf<[u64; 3], 5>, f5: Leaf<[u64; 4], 4>, f0: Leaf<[u64; 4], 0>, f2: Leaf<[u64; 1], 2>, f3: Leaf<[u64; 1], 2>, f4: Leaf<[u8; 20], 3>, f7: Leaf<[u8; 1], 6> }, f0 f1 f2 f3 f4 f5 f6 f7);
row!(visit_39, 72, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u8; 20], 1>, f2: Leaf<[u8; 20], 1> }, f0 f1 f2);
row!(visit_40, 64, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u8; 20], 1>, f2: Leaf<[u8; 20], 1> }, f0 f1 f2);
row!(visit_41, 32, align(8), { f1: Leaf<[u64; 1], 1>, f0: Leaf<[u8; 20], 0> }, f0 f1);
row!(visit_42, 88, align(8), { f0: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 7], 2>, f1: Leaf<[u32; 2], 1> }, f0 f1 f2);
row!(visit_43, 56, align(8), { f1: Leaf<[u64; 4], 1>, f0: Leaf<[u64; 3], 0> }, f0 f1);
row!(visit_44, 32, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 1], 1>, f3: Leaf<[u64; 1], 2> }, f0 f1 f2 f3);
row!(visit_45, 144, align(8), { f0: Leaf<[u64; 9], 0>, f1: Leaf<[u64; 9], 1> }, f0 f1);
row!(visit_46, 56, align(8), { f2: Leaf<[u64; 3], 2>, f1: Leaf<[u64; 1], 1>, f0: Leaf<[u8; 20], 0> }, f0 f1 f2);
row!(visit_47, 32, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 0>, f3: Leaf<[u64; 1], 0> }, f0 f1 f2 f3);
row!(visit_48, 56, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u8; 21], 2>, f3: Leaf<[u8; 1], 3> }, f0 f1 f2 f3);
row!(visit_49, 88, align(8), { f0: Leaf<[u64; 2], 0>, f1: Leaf<[u64; 9], 1> }, f0 f1);
row!(visit_50, 128, align(8), { f1: Leaf<[u64; 9], 1>, f3: Leaf<[u64; 5], 3>, f0: Leaf<[u32; 3], 0>, f2: Leaf<[u8; 1], 2> }, f0 f1 f2 f3);
row!(visit_51, 192, align(8), { f3: Leaf<[u64; 4], 2>, f0: Leaf<[u64; 1], 0>, f5: Leaf<[u64; 11], 3>, f1: Leaf<[u8; 20], 1>, f2: Leaf<[u8; 20], 1>, f4: Leaf<[u8; 20], 1> }, f0 f1 f2 f3 f4 f5);
row!(visit_52, 216, align(8), { f2: Leaf<[u64; 23], 1>, f3: Leaf<[u64; 2], 2>, f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0> }, f0 f1 f2 f3);
row!(visit_53, 56, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u8; 20], 1> }, f0 f1);
row!(visit_54, 24, align(8), { f0: Leaf<[u64; 2], 0>, f1: Leaf<[u64; 1], 1> }, f0 f1);
row!(visit_55, 32, align(8), { f1: Leaf<[u64; 3], 1>, f0: Leaf<[u64; 1], 0> }, f0 f1);
row!(visit_56, 48, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 2], 1> }, f0 f1);
row!(visit_57, 432, align(8), { f0: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 19], 2>, f3: Leaf<[u64; 8], 3>, f4: Leaf<[u64; 4], 4>, f5: Leaf<[u64; 4], 5>, f6: Leaf<[u64; 4], 6>, f7: Leaf<[u64; 4], 6>, f8: Leaf<[u64; 4], 7>, f1: Leaf<[u64; 4], 1> }, f0 f1 f2 f3 f4 f5 f6 f7 f8);
row!(visit_58, 32, align(8), { f2: Leaf<[u64; 2], 2>, f1: Leaf<[u64; 1], 1>, f0: Leaf<[u8; 1], 0> }, f0 f1 f2);
row!(visit_59, 32, align(8), { f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 1], 1>, f0: Leaf<[u32; 3], 0> }, f0 f1 f2);
row!(visit_60, 64, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 4], 1>, f2: Leaf<[u64; 1], 2> }, f0 f1 f2);
row!(visit_61, 16, align(8), { f1: Leaf<[u64; 1], 1>, f0: Leaf<[u8; 1], 0> }, f0 f1);
row!(visit_62, 48, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u8; 20], 1>, f2: Leaf<[u8; 20], 1> }, f0 f1 f2);
row!(visit_63, 200, align(8), { f7: Leaf<[u64; 3], 2>, f8: Leaf<[u64; 3], 2>, f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 0>, f3: Leaf<[u64; 1], 0>, f4: Leaf<[u64; 5], 1>, f5: Leaf<[u64; 5], 1>, f6: Leaf<[u64; 5], 1> }, f0 f1 f2 f3 f4 f5 f6 f7 f8);
row!(visit_64, 40, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 0>, f3: Leaf<[u64; 1], 0>, f4: Leaf<[u64; 1], 0> }, f0 f1 f2 f3 f4);
row!(visit_65, 144, align(8), { f0: Leaf<[u64; 8], 0>, f1: Leaf<[u64; 3], 1>, f2: Leaf<[u64; 3], 1>, f4: Leaf<[u64; 1], 3>, f3: Leaf<[u8; 21], 2> }, f0 f1 f2 f3 f4);
row!(visit_66, 104, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 1], 1>, f3: Leaf<[u64; 3], 2>, f4: Leaf<[u64; 3], 3> }, f0 f1 f2 f3 f4);
row!(visit_67, 80, align(8), { f2: Leaf<[u64; 3], 2>, f4: Leaf<[u64; 4], 4>, f1: Leaf<[u64; 1], 1>, f0: Leaf<[u32; 3], 0>, f3: Leaf<[u8; 1], 3> }, f0 f1 f2 f3 f4);
row!(visit_68, 12, align(4), { f2: Leaf<[u32; 1], 2>, f0: Leaf<[u32; 1], 0>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2);
row!(visit_69, 32, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u8; 21], 1> }, f0 f1);
row!(visit_70, 16, align(8), { f2: Leaf<[u64; 1], 2>, f0: Leaf<[u32; 1], 0>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2);
row!(visit_71, 48, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 3], 0> }, f0 f1);
row!(visit_72, 32, align(8), { f1: Leaf<[u64; 3], 1>, f0: Leaf<[u32; 1], 0> }, f0 f1);
row!(visit_73, 176, align(8), { f0: Leaf<[u64; 18], 0>, f2: Leaf<[u64; 3], 2>, f1: Leaf<[u64; 1], 1> }, f0 f1 f2);
row!(visit_74, 80, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 1], 1>, f3: Leaf<[u64; 3], 2> }, f0 f1 f2 f3);
row!(visit_75, 280, align(8), { f0: Leaf<[u64; 9], 0>, f1: Leaf<[u64; 9], 1>, f2: Leaf<[u64; 9], 2>, f3: Leaf<[u64; 4], 3>, f4: Leaf<[u64; 4], 4> }, f0 f1 f2 f3 f4);
row!(visit_76, 112, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 4], 0>, f2: Leaf<[u64; 6], 1> }, f0 f1 f2);
row!(visit_77, 96, align(8), { f0: Leaf<[u64; 3], 0>, f4: Leaf<[u64; 3], 4>, f2: Leaf<[u64; 4], 2>, f1: Leaf<[u64; 1], 1>, f3: Leaf<[u64; 1], 3> }, f0 f1 f2 f3 f4);
row!(visit_78, 32, align(8), { f0: Leaf<[u64; 2], 0>, f1: Leaf<[u32; 3], 1> }, f0 f1);
row!(visit_79, 24, align(8), { f2: Leaf<[u64; 1], 2>, f4: Leaf<[u64; 1], 3>, f0: Leaf<[u32; 1], 0>, f1: Leaf<[u8; 1], 1>, f3: Leaf<[u8; 1], 1>, f5: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4 f5);
row!(visit_80, 32, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u8; 1], 1>, f2: Leaf<[u8; 1], 1> }, f0 f1 f2);
row!(visit_81, 56, align(8), { f5: Leaf<[u64; 2], 3>, f2: Leaf<[u64; 1], 2>, f3: Leaf<[u64; 1], 2>, f0: Leaf<[u32; 1], 0>, f6: Leaf<[u8; 17], 4>, f1: Leaf<[u8; 1], 1>, f4: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4 f5 f6);
row!(visit_82, 16, align(8), { f1: Leaf<[u64; 1], 1>, f0: Leaf<[u32; 1], 0> }, f0 f1);
row!(visit_83, 112, align(8), { f1: Leaf<[u64; 3], 1>, f2: Leaf<[u64; 3], 1>, f4: Leaf<[u64; 3], 3>, f3: Leaf<[u64; 3], 2>, f0: Leaf<[u32; 3], 0> }, f0 f1 f2 f3 f4);
row!(visit_84, 80, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 7], 1> }, f0 f1);
row!(visit_85, 21, align(1), { f0: Leaf<[u8; 20], 0>, f1: Leaf<[u8; 1], 1> }, f0 f1);
row!(visit_86, 72, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 4], 1>, f2: Leaf<[u32; 1], 2> }, f0 f1 f2);
row!(visit_87, 64, align(8), { f2: Leaf<[u64; 2], 2>, f0: Leaf<[u64; 2], 0>, f4: Leaf<[u64; 1], 4>, f1: Leaf<[u64; 1], 1>, f3: Leaf<[u64; 1], 3>, f5: Leaf<[u64; 1], 1> }, f0 f1 f2 f3 f4 f5);
row!(visit_88, 32, align(4), { f0: Leaf<[u32; 3], 0>, f1: Leaf<[u8; 20], 1> }, f0 f1);
row!(visit_89, 224, align(8), { f1: Leaf<[u64; 16], 1>, f2: Leaf<[u64; 4], 2>, f4: Leaf<[u64; 4], 4>, f3: Leaf<[u32; 1], 3>, f0: Leaf<[u8; 21], 0> }, f0 f1 f2 f3 f4);
row!(visit_90, 56, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u32; 3], 1>, f2: Leaf<[u8; 20], 2> }, f0 f1 f2);
row!(visit_91, 64, align(8), { f5: Leaf<[u64; 4], 3>, f0: Leaf<[u64; 1], 0>, f3: Leaf<[u64; 1], 2>, f4: Leaf<[u64; 1], 2>, f1: Leaf<[u8; 1], 1>, f2: Leaf<[u8; 1], 1>, f6: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4 f5 f6);
row!(visit_92, 160, align(8), { f5: Leaf<[u64; 4], 3>, f7: Leaf<[u64; 4], 5>, f6: Leaf<[u64; 1], 4>, f0: Leaf<[u8; 20], 0>, f1: Leaf<[u8; 20], 0>, f2: Leaf<[u8; 20], 1>, f3: Leaf<[u8; 20], 1>, f4: Leaf<[u8; 1], 2> }, f0 f1 f2 f3 f4 f5 f6 f7);
row!(visit_93, 56, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 3], 1> }, f0 f1);
row!(visit_94, 360, align(8), { f0: Leaf<[u64; 9], 0>, f1: Leaf<[u64; 9], 1>, f2: Leaf<[u64; 9], 2>, f3: Leaf<[u64; 9], 3>, f4: Leaf<[u64; 9], 4> }, f0 f1 f2 f3 f4);
row!(visit_95, 120, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 9], 2>, f3: Leaf<[u64; 1], 3> }, f0 f1 f2 f3);
row!(visit_96, 88, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 7], 1>, f2: Leaf<[u8; 1], 2> }, f0 f1 f2);
row!(visit_97, 120, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 4], 1>, f2: Leaf<[u64; 4], 2>, f3: Leaf<[u64; 1], 3>, f4: Leaf<[u64; 1], 3>, f5: Leaf<[u64; 1], 4> }, f0 f1 f2 f3 f4 f5);
row!(visit_98, 328, align(8), { f4: Leaf<[u64; 2], 4>, f1: Leaf<[u64; 30], 1>, f2: Leaf<[u64; 2], 2>, f0: Leaf<[u8; 20], 0>, f3: Leaf<[u8; 1], 3>, f5: Leaf<[u8; 33], 5> }, f0 f1 f2 f3 f4 f5);
row!(visit_99, 80, align(8), { f0: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 4], 2>, f1: Leaf<[u64; 1], 1>, f3: Leaf<[u64; 1], 3>, f4: Leaf<[u64; 1], 1> }, f0 f1 f2 f3 f4);
row!(visit_100, 48, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 1], 1>, f3: Leaf<[u64; 1], 1>, f4: Leaf<[u64; 1], 1>, f5: Leaf<[u64; 1], 1> }, f0 f1 f2 f3 f4 f5);
row!(visit_101, 24, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u32; 3], 1> }, f0 f1);
row!(visit_102, 128, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 3], 0>, f3: Leaf<[u64; 4], 2>, f5: Leaf<[u64; 1], 4>, f2: Leaf<[u32; 3], 1>, f4: Leaf<[u8; 20], 3>, f6: Leaf<[u8; 1], 5> }, f0 f1 f2 f3 f4 f5 f6);
row!(visit_103, 32, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 1>, f3: Leaf<[u32; 3], 3>, f2: Leaf<[u8; 1], 2> }, f0 f1 f2 f3);
row!(visit_104, 104, align(8), { f1: Leaf<[u64; 3], 1>, f2: Leaf<[u64; 6], 2>, f0: Leaf<[u64; 4], 0> }, f0 f1 f2);
row!(visit_105, 96, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 3], 1>, f3: Leaf<[u64; 3], 3>, f2: Leaf<[u64; 3], 2> }, f0 f1 f2 f3);
row!(visit_106, 32, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 1], 2>, f3: Leaf<[u64; 1], 2> }, f0 f1 f2 f3);
row!(visit_107, 176, align(8), { f3: Leaf<[u64; 8], 3>, f2: Leaf<[u64; 9], 2>, f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 1], 1>, f4: Leaf<[u64; 1], 4> }, f0 f1 f2 f3 f4);
row!(visit_108, 48, align(8), { f2: Leaf<[u64; 1], 2>, f0: Leaf<[u8; 20], 0>, f1: Leaf<[u8; 20], 1> }, f0 f1 f2);
row!(visit_109, 40, align(8), { f1: Leaf<[u64; 4], 1>, f0: Leaf<[u64; 1], 0> }, f0 f1);
row!(visit_110, 32, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 1], 1> }, f0 f1);
row!(visit_111, 104, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 4], 1>, f2: Leaf<[u64; 3], 2>, f3: Leaf<[u64; 3], 2> }, f0 f1 f2 f3);
row!(visit_112, 80, align(8), { f1: Leaf<[u64; 7], 1>, f0: Leaf<[u64; 3], 0> }, f0 f1);
row!(visit_113, 48, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 1>, f4: Leaf<[u64; 1], 3>, f3: Leaf<[u32; 3], 2> }, f0 f1 f2 f3 f4);
row!(visit_114, 32, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 1], 0>, f3: Leaf<[u8; 1], 2> }, f0 f1 f2 f3);
row!(visit_115, 120, align(8), { f1: Leaf<[u64; 5], 1>, f2: Leaf<[u64; 4], 2>, f0: Leaf<[u64; 1], 0>, f4: Leaf<[u64; 2], 4>, f5: Leaf<[u64; 1], 5>, f3: Leaf<[u32; 3], 3> }, f0 f1 f2 f3 f4 f5);
row!(visit_116, 256, align(8), { f6: Leaf<[u64; 25], 1>, f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 0>, f3: Leaf<[u64; 1], 0>, f4: Leaf<[u64; 1], 0>, f5: Leaf<[u64; 1], 0>, f7: Leaf<[u64; 1], 0> }, f0 f1 f2 f3 f4 f5 f6 f7);
row!(visit_117, 80, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 4], 1>, f2: Leaf<[u64; 2], 2> }, f0 f1 f2);
row!(visit_118, 28, align(4), { f0: Leaf<[u32; 3], 0>, f1: Leaf<[u32; 3], 0>, f2: Leaf<[u8; 1], 1> }, f0 f1 f2);
row!(visit_119, 24, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 1> }, f0 f1 f2);
row!(visit_120, 88, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 4], 1>, f2: Leaf<[u64; 3], 2> }, f0 f1 f2);
row!(visit_121, 64, align(8), { f3: Leaf<[u64; 2], 2>, f5: Leaf<[u64; 2], 2>, f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 1>, f4: Leaf<[u8; 1], 3> }, f0 f1 f2 f3 f4 f5);
row!(visit_122, 36, align(4), { f1: Leaf<[u32; 3], 1>, f0: Leaf<[u8; 21], 0> }, f0 f1);
row!(visit_123, 80, align(8), { f0: Leaf<[u32; 3], 0>, f1: Leaf<[u64; 8], 1> }, f0 f1);
row!(visit_124, 352, align(16), { f0: Leaf<[u32; 3], 0>, f1: Leaf<[u128; 21], 1> }, f0 f1);
row!(visit_125, 72, align(8), { f0: Leaf<[u64; 2], 0>, f1: Leaf<[u64; 4], 1>, f2: Leaf<[u64; 3], 2> }, f0 f1 f2);
row!(visit_126, 88, align(8), { f1: Leaf<[u64; 3], 1>, f2: Leaf<[u64; 3], 1>, f4: Leaf<[u64; 1], 3>, f0: Leaf<[u8; 4], 0>, f5: Leaf<[u8; 20], 4>, f3: Leaf<[u8; 1], 2> }, f0 f1 f2 f3 f4 f5);
row!(visit_127, 80, align(8), { f0: Leaf<[u64; 8], 0>, f1: Leaf<[u8; 5], 1>, f2: Leaf<[u8; 5], 1> }, f0 f1 f2);
row!(visit_128, 48, align(8), { f0: Leaf<[u8; 20], 0>, f1: Leaf<[u64; 3], 1> }, f0 f1);
row!(visit_129, 32, align(4), { f0: Leaf<[u8; 20], 0>, f1: Leaf<[u32; 3], 1> }, f0 f1);
row!(visit_130, 16, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u8; 1], 1> }, f0 f1);
row!(visit_131, 48, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 1], 2> }, f0 f1 f2);
row!(visit_132, 24, align(8), { f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 1], 2>, f0: Leaf<[u8; 1], 0>, f3: Leaf<[u8; 1], 3>, f4: Leaf<[u8; 1], 3> }, f0 f1 f2 f3 f4);
row!(visit_133, 40, align(8), { f1: Leaf<[u64; 2], 1>, f2: Leaf<[u64; 2], 2>, f3: Leaf<[u8; 1], 3>, f4: Leaf<[u8; 1], 3>, f0: Leaf<[u8; 1], 0> }, f0 f1 f2 f3 f4);
row!(visit_134, 40, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 1], 1> }, f0 f1);
row!(visit_135, 16, align(8), { f1: Leaf<[u64; 1], 1>, f0: Leaf<[u64; 1], 0> }, f0 f1);
row!(visit_136, 16, align(8), { f1: Leaf<[u64; 1], 1>, f0: Leaf<[u8; 1], 0>, f2: Leaf<[u8; 1], 2> }, f0 f1 f2);
row!(visit_137, 512, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 46], 1>, f2: Leaf<[u64; 11], 2>, f3: Leaf<[u64; 4], 3> }, f0 f1 f2 f3);
row!(visit_138, 88, align(8), { f0: Leaf<[u64; 5], 0>, f2: Leaf<[u64; 1], 2>, f1: Leaf<[u64; 3], 1>, f3: Leaf<[u64; 1], 3>, f4: Leaf<[u64; 1], 4> }, f0 f1 f2 f3 f4);
row!(visit_139, 72, align(8), { f3: Leaf<[u64; 6], 3>, f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 1], 2> }, f0 f1 f2 f3);
row!(visit_140, 944, align(8), { f2: Leaf<[u64; 111], 2>, f0: Leaf<[u64; 5], 0>, f1: Leaf<[u64; 2], 1> }, f0 f1 f2);
row!(visit_141, 128, align(8), { f0: Leaf<[u64; 7], 0>, f1: Leaf<[u64; 9], 1> }, f0 f1);
row!(visit_142, 152, align(8), { f0: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 6], 2>, f3: Leaf<[u64; 4], 3>, f1: Leaf<[u64; 6], 1> }, f0 f1 f2 f3);
row!(visit_143, 112, align(8), { f1: Leaf<[u8; 32], 1>, f0: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 9], 2> }, f0 f1 f2);
row!(visit_144, 128, align(8), { f1: Leaf<[u64; 3], 1>, f2: Leaf<[u64; 3], 1>, f3: Leaf<[u64; 4], 2>, f0: Leaf<[u64; 6], 0> }, f0 f1 f2 f3);
row!(visit_145, 64, align(8), { f0: Leaf<[u64; 4], 0>, f4: Leaf<[u64; 1], 4>, f2: Leaf<[u8; 20], 2>, f1: Leaf<[u8; 1], 1>, f3: Leaf<[u8; 1], 3> }, f0 f1 f2 f3 f4);
row!(visit_146, 96, align(8), { f2: Leaf<[u64; 2], 2>, f3: Leaf<[u64; 2], 2>, f4: Leaf<[u64; 1], 3>, f5: Leaf<[u64; 1], 4>, f0: Leaf<[u8; 20], 0>, f1: Leaf<[u8; 21], 1> }, f0 f1 f2 f3 f4 f5);
row!(visit_147, 176, align(8), { f0: Leaf<[u64; 19], 0>, f1: Leaf<[u64; 3], 1> }, f0 f1);
row!(visit_148, 48, align(8), { f1: Leaf<[u64; 3], 1>, f0: Leaf<[u8; 20], 0> }, f0 f1);
row!(visit_149, 72, align(8), { f2: Leaf<[u64; 3], 2>, f0: Leaf<[u64; 4], 0>, f4: Leaf<[u64; 1], 4>, f3: Leaf<[u8; 1], 3>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4);
row!(visit_150, 80, align(8), { f0: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 3], 2>, f1: Leaf<[u64; 4], 1> }, f0 f1 f2);
row!(visit_151, 200, align(8), { f1: Leaf<[u8; 64], 1>, f0: Leaf<[u8; 32], 0>, f3: Leaf<[u64; 9], 3>, f4: Leaf<[u64; 1], 4>, f2: Leaf<[u8; 20], 2> }, f0 f1 f2 f3 f4);
row!(visit_152, 88, align(8), { f2: Leaf<[u64; 3], 2>, f0: Leaf<[u64; 4], 0>, f4: Leaf<[u64; 1], 4>, f3: Leaf<[u8; 20], 3>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4);
row!(visit_153, 48, align(8), { f2: Leaf<[u64; 2], 2>, f1: Leaf<[u64; 3], 1>, f0: Leaf<[u64; 1], 0> }, f0 f1 f2);
row!(visit_154, 104, align(8), { f1: Leaf<[u64; 6], 1>, f2: Leaf<[u64; 6], 2>, f0: Leaf<[u64; 1], 0> }, f0 f1 f2);
row!(visit_155, 128, align(8), { f1: Leaf<[u64; 6], 1>, f2: Leaf<[u64; 6], 1>, f3: Leaf<[u64; 3], 2>, f0: Leaf<[u64; 1], 0> }, f0 f1 f2 f3);
row!(visit_156, 64, align(8), { f0: Leaf<[u64; 4], 0>, f4: Leaf<[u64; 1], 4>, f2: Leaf<[u8; 20], 2>, f3: Leaf<[u8; 1], 3>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4);
row!(visit_157, 72, align(8), { f2: Leaf<[u64; 3], 2>, f0: Leaf<[u64; 4], 0>, f3: Leaf<[u64; 1], 3>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3);
row!(visit_158, 56, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 4], 1> }, f0 f1);
row!(visit_159, 104, align(8), { f0: Leaf<[u64; 4], 0>, f1: Leaf<[u64; 9], 1> }, f0 f1);
row!(visit_160, 128, align(8), { f2: Leaf<[u64; 1], 1>, f3: Leaf<[u64; 1], 2>, f4: Leaf<[u64; 9], 3>, f0: Leaf<[u8; 20], 0>, f1: Leaf<[u8; 20], 0> }, f0 f1 f2 f3 f4);
row!(visit_161, 32, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u8; 20], 1> }, f0 f1);
row!(visit_162, 88, align(8), { f4: Leaf<[u8; 32], 3>, f2: Leaf<[u64; 1], 1>, f3: Leaf<[u64; 1], 2>, f0: Leaf<[u8; 20], 0>, f1: Leaf<[u8; 20], 0> }, f0 f1 f2 f3 f4);
row!(visit_163, 64, align(8), { f0: Leaf<[u64; 4], 0>, f3: Leaf<[u64; 1], 3>, f2: Leaf<[u8; 20], 2>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3);
row!(visit_164, 40, align(8), { f2: Leaf<[u64; 1], 1>, f0: Leaf<[u32; 3], 0>, f1: Leaf<[u32; 3], 0>, f3: Leaf<[u8; 1], 2>, f4: Leaf<[u8; 1], 3> }, f0 f1 f2 f3 f4);
row!(visit_165, 48, align(8), { f4: Leaf<[u64; 1], 1>, f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 0>, f3: Leaf<[u64; 1], 0>, f5: Leaf<[u64; 1], 2> }, f0 f1 f2 f3 f4 f5);
row!(visit_166, 48, align(8), { f0: Leaf<[u64; 2], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u32; 3], 2>, f3: Leaf<[u32; 3], 2> }, f0 f1 f2 f3);
row!(visit_167, 64, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f3: Leaf<[u64; 1], 0>, f4: Leaf<[u8; 32], 2>, f2: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4);
row!(visit_168, 368, align(8), { f1: Leaf<[u64; 9], 1>, f6: Leaf<[u64; 9], 6>, f7: Leaf<[u64; 9], 6>, f8: Leaf<[u64; 9], 6>, f0: Leaf<[u64; 4], 0>, f2: Leaf<[u64; 1], 2>, f3: Leaf<[u64; 1], 3>, f4: Leaf<[u64; 3], 4>, f5: Leaf<[u8; 1], 5> }, f0 f1 f2 f3 f4 f5 f6 f7 f8);
row!(visit_169, 40, align(8), { f1: Leaf<[u64; 1], 1>, f2: Leaf<[u32; 3], 2>, f0: Leaf<[u8; 20], 0> }, f0 f1 f2);
row!(visit_170, 56, align(8), { f1: Leaf<[u64; 2], 1>, f2: Leaf<[u64; 2], 1>, f0: Leaf<[u64; 3], 0> }, f0 f1 f2);
row!(visit_171, 80, align(8), { f0: Leaf<[u64; 4], 0>, f2: Leaf<[u8; 32], 2>, f4: Leaf<[u64; 1], 4>, f1: Leaf<[u8; 1], 1>, f3: Leaf<[u8; 1], 3> }, f0 f1 f2 f3 f4);
row!(visit_172, 96, align(8), { f2: Leaf<[u64; 3], 2>, f3: Leaf<[u64; 3], 3>, f0: Leaf<[u64; 4], 0>, f4: Leaf<[u64; 1], 4>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4);
row!(visit_173, 32, align(8), { f1: Leaf<[u64; 2], 1>, f0: Leaf<[u32; 3], 0> }, f0 f1);
row!(visit_174, 56, align(8), { f0: Leaf<[u64; 4], 0>, f2: Leaf<[u64; 1], 2>, f3: Leaf<[u64; 1], 3>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3);
row!(visit_175, 120, align(8), { f2: Leaf<[u64; 3], 2>, f3: Leaf<[u64; 3], 2>, f4: Leaf<[u64; 3], 3>, f0: Leaf<[u64; 4], 0>, f5: Leaf<[u64; 1], 4>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4 f5);
row!(visit_176, 64, align(8), { f1: Leaf<[u64; 2], 1>, f0: Leaf<[u64; 1], 0>, f3: Leaf<[u64; 3], 3>, f4: Leaf<[u64; 1], 4>, f2: Leaf<[u32; 1], 2> }, f0 f1 f2 f3 f4);
row!(visit_177, 40, align(8), { f1: Leaf<[u64; 2], 1>, f2: Leaf<[u64; 1], 2>, f3: Leaf<[u64; 1], 3>, f0: Leaf<[u8; 1], 0> }, f0 f1 f2 f3);
row!(visit_178, 104, align(8), { f3: Leaf<[u64; 2], 3>, f4: Leaf<[u64; 2], 3>, f1: Leaf<[u64; 3], 1>, f2: Leaf<[u64; 3], 2>, f0: Leaf<[u8; 20], 0>, f7: Leaf<[u8; 1], 5>, f5: Leaf<[u8; 1], 4>, f6: Leaf<[u8; 1], 4>, f8: Leaf<[u8; 1], 6> }, f0 f1 f2 f3 f4 f5 f6 f7 f8);
row!(visit_179, 192, align(8), { f2: Leaf<[u64; 3], 2>, f3: Leaf<[u64; 3], 2>, f4: Leaf<[u64; 3], 2>, f5: Leaf<[u64; 3], 2>, f6: Leaf<[u64; 3], 3>, f7: Leaf<[u64; 3], 2>, f0: Leaf<[u64; 4], 0>, f8: Leaf<[u64; 1], 4>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4 f5 f6 f7 f8);
row!(visit_180, 24, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 0> }, f0 f1 f2);
row!(visit_181, 200, align(8), { f0: Leaf<[u64; 23], 0>, f1: Leaf<[u64; 2], 1> }, f0 f1);
row!(visit_182, 96, align(8), { f2: Leaf<[u64; 3], 2>, f3: Leaf<[u64; 3], 3>, f0: Leaf<[u64; 4], 0>, f5: Leaf<[u64; 1], 5>, f1: Leaf<[u8; 1], 1>, f4: Leaf<[u8; 1], 4> }, f0 f1 f2 f3 f4 f5);
row!(visit_183, 32, align(8), { f1: Leaf<[u64; 3], 1>, f2: Leaf<[u32; 1], 2>, f3: Leaf<[u8; 1], 3>, f0: Leaf<[u8; 1], 0> }, f0 f1 f2 f3);
row!(visit_184, 232, align(8), { f0: Leaf<[u64; 9], 0>, f4: Leaf<[u64; 9], 4>, f3: Leaf<[u64; 4], 3>, f1: Leaf<[u64; 3], 1>, f5: Leaf<[u64; 3], 5>, f2: Leaf<[u8; 1], 2> }, f0 f1 f2 f3 f4 f5);
row!(visit_185, 48, align(8), { f0: Leaf<[u64; 4], 0>, f3: Leaf<[u64; 1], 3>, f1: Leaf<[u8; 1], 1>, f2: Leaf<[u8; 1], 2> }, f0 f1 f2 f3);
row!(visit_186, 88, align(8), { f4: Leaf<[u64; 4], 4>, f0: Leaf<[u8; 32], 0>, f2: Leaf<[u64; 1], 2>, f3: Leaf<[u64; 1], 3>, f1: Leaf<[u32; 1], 1> }, f0 f1 f2 f3 f4);
row!(visit_187, 152, align(8), { f1: Leaf<[u64; 3], 1>, f2: Leaf<[u64; 3], 2>, f3: Leaf<[u64; 6], 3>, f4: Leaf<[u64; 6], 4>, f0: Leaf<[u64; 1], 0> }, f0 f1 f2 f3 f4);
row!(visit_188, 80, align(8), { f2: Leaf<[u64; 6], 2>, f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 3], 1> }, f0 f1 f2);
row!(visit_189, 88, align(8), { f3: Leaf<[u64; 3], 3>, f0: Leaf<[u64; 4], 0>, f4: Leaf<[u64; 1], 4>, f2: Leaf<[u8; 20], 2>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4);
row!(visit_190, 200, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 22], 1> }, f0 f1);
row!(visit_191, 72, align(8), { f0: Leaf<[u64; 4], 0>, f3: Leaf<[u64; 1], 3>, f5: Leaf<[u64; 1], 5>, f2: Leaf<[u8; 20], 2>, f1: Leaf<[u8; 1], 1>, f4: Leaf<[u8; 1], 4> }, f0 f1 f2 f3 f4 f5);
row!(visit_192, 32, align(8), { f2: Leaf<[u64; 1], 2>, f0: Leaf<[u8; 20], 0>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2);
row!(visit_193, 56, align(8), { f3: Leaf<[u64; 1], 3>, f0: Leaf<[u64; 2], 0>, f1: Leaf<[u64; 2], 1>, f2: Leaf<[u64; 1], 2>, f4: Leaf<[u32; 1], 4> }, f0 f1 f2 f3 f4);
row!(visit_194, 80, align(8), { f1: Leaf<[u64; 9], 1>, f0: Leaf<[u64; 1], 0> }, f0 f1);
row!(visit_195, 152, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 3], 0>, f3: Leaf<[u64; 3], 0>, f4: Leaf<[u64; 3], 1>, f5: Leaf<[u64; 3], 0>, f6: Leaf<[u64; 1], 2> }, f0 f1 f2 f3 f4 f5 f6);
row!(visit_196, 40, align(8), { f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 1], 2>, f0: Leaf<[u8; 20], 0> }, f0 f1 f2);
row!(visit_197, 96, align(8), { f1: Leaf<[u64; 1], 1>, f2: Leaf<[u64; 8], 2>, f0: Leaf<[u8; 20], 0> }, f0 f1 f2);
row!(visit_198, 168, align(8), { f6: Leaf<[u64; 2], 3>, f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 3], 1>, f3: Leaf<[u64; 3], 0>, f5: Leaf<[u64; 3], 0>, f8: Leaf<[u64; 3], 0>, f4: Leaf<[u8; 1], 2>, f7: Leaf<[u8; 1], 2> }, f0 f1 f2 f3 f4 f5 f6 f7 f8);
row!(visit_199, 88, align(8), { f4: Leaf<[u64; 4], 3>, f2: Leaf<[u64; 3], 2>, f5: Leaf<[u64; 3], 4>, f0: Leaf<[u32; 1], 0>, f1: Leaf<[u8; 1], 1>, f3: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4 f5);
row!(visit_200, 32, align(8), { f0: Leaf<[u64; 1], 0>, f1: Leaf<[u64; 3], 1> }, f0 f1);
row!(visit_201, 24, align(8), { f1: Leaf<[u64; 2], 1>, f0: Leaf<[u64; 1], 0> }, f0 f1);
row!(visit_202, 48, align(8), { f1: Leaf<[u64; 2], 1>, f2: Leaf<[u64; 3], 2>, f3: Leaf<[u8; 1], 3>, f4: Leaf<[u8; 1], 3>, f0: Leaf<[u8; 1], 0> }, f0 f1 f2 f3 f4);
row!(visit_203, 40, align(8), { f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 1], 1>, f2: Leaf<[u8; 1], 2> }, f0 f1 f2);
row!(visit_204, 72, align(8), { f2: Leaf<[u64; 3], 2>, f3: Leaf<[u64; 3], 3>, f0: Leaf<[u8; 20], 0>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3);
row!(visit_205, 40, align(8), { f2: Leaf<[u64; 3], 2>, f1: Leaf<[u64; 1], 1>, f0: Leaf<[u8; 1], 0> }, f0 f1 f2);
row!(visit_206, 72, align(8), { f2: Leaf<[u64; 4], 1>, f0: Leaf<[u8; 20], 0>, f1: Leaf<[u8; 20], 0> }, f0 f1 f2);
row!(visit_207, 20, align(4), { f1: Leaf<[u8; 16], 1>, f0: Leaf<[u32; 1], 0> }, f0 f1);
row!(visit_208, 80, align(8), { f4: Leaf<[u64; 2], 4>, f0: Leaf<[u64; 3], 0>, f1: Leaf<[u64; 3], 1>, f2: Leaf<[u64; 1], 2>, f3: Leaf<[u64; 1], 3> }, f0 f1 f2 f3 f4);
row!(visit_209, 56, align(8), { f0: Leaf<[u64; 3], 0>, f2: Leaf<[u64; 3], 2>, f3: Leaf<[u32; 1], 3>, f4: Leaf<[u8; 1], 4>, f1: Leaf<[u8; 1], 1> }, f0 f1 f2 f3 f4);
row!(visit_210, 40, align(8), { f1: Leaf<[u64; 2], 1>, f0: Leaf<[u64; 1], 0>, f2: Leaf<[u64; 1], 0>, f3: Leaf<[u64; 1], 2> }, f0 f1 f2 f3);
row!(visit_211, 22, align(1), { f2: Leaf<[u8; 1], 2>, f0: Leaf<[u8; 1], 0>, f1: Leaf<[u8; 20], 1> }, f0 f1 f2);

#[cfg(test)]
mod tests {
    use super::*;

    #[unsafe(no_mangle)]
    fn leaf(id: usize, out: &mut Node) -> u8 {
        let Node::Children(seen) = out else { return 1 };
        seen.extend((0..=id).map(|_| Node::Leaf));
        seen.push(Node::Empty);
        4
    }
    #[unsafe(no_mangle)]
    fn empty(_: usize) -> Node {
        Node::Empty
    }
    #[unsafe(no_mangle)]
    fn sink(out: &mut Node, parts: &[&[&dyn Visit]]) -> u8 {
        parts.iter().flat_map(|p| p.iter()).fold(4, |s, v| if s == 4 { v.visit(out) } else { s })
    }

    #[test]
    fn visits_every_field_once() {
        // The first two fields of visit_0 share leaf type 0 and the third has type 1.
        let row = unsafe { std::mem::zeroed::<visit_0::Row>() };
        let mut out = Node::Children(Vec::new());
        assert_eq!(visit_0::visit_0(&row, &mut out), 4);
        let Node::Children(seen) = &out else { panic!() };
        let runs: Vec<_> = seen.split(|n| matches!(n, Node::Empty)).map(<[_]>::len).collect();
        assert_eq!(runs, [1, 1, 2, 0]);
        assert_eq!(visit_0::visit_0(&row, &mut Node::Empty), 1);
    }
}

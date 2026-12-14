#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
//! VecDeque<T> clone/extend over std tuples and layout stand-ins, compiled with codegen-units = 2:
//! in that context Cloned<vec_deque::Iter<T>>::fold/try_fold stay out of line, as in one #115 region.
use std::collections::VecDeque;
use std::hint::black_box as bb;
/// Pure layout stand-ins: plain structs with derived Clone/Copy only, no hand-written impls.
/// The `[u8; 0]` field of the Z* stand-ins keeps the derived clone field-wise.
pub mod standin {
    #[repr(C)] #[derive(Clone)] pub struct R0(pub f64, pub u64, pub [u8; 0]); // size 8 fields ((0, -8), (8, 8))
    #[derive(Clone)] pub struct N0(pub f64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C0(pub f64, pub u64);
    #[derive(Clone, Copy)] pub struct K0(pub f64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R1(pub f64, pub u64, pub f64, pub [u8; 0]); // size 8 fields ((0, -8), (8, 8), (16, -8))
    #[derive(Clone)] pub struct N1(pub f64, pub u64, pub f64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C1(pub f64, pub u64, pub f64);
    #[derive(Clone, Copy)] pub struct K1(pub f64, pub u64, pub f64);
    #[repr(C)] #[derive(Clone)] pub struct R2(pub u8, pub [u8; 0]); // size 8 fields ((0, 1),)
    #[derive(Clone)] pub struct N2(pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C2(pub u8);
    #[derive(Clone, Copy)] pub struct K2(pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R3(pub u8, pub u64, pub [u8; 0]); // size 8 fields ((0, 1), (8, 8))
    #[derive(Clone)] pub struct N3(pub u8, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C3(pub u8, pub u64);
    #[derive(Clone, Copy)] pub struct K3(pub u8, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R4(pub u8, pub u64, pub u8, pub [u8; 0]); // size 8 fields ((0, 1), (8, 8), (16, 1))
    #[derive(Clone)] pub struct N4(pub u8, pub u64, pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C4(pub u8, pub u64, pub u8);
    #[derive(Clone, Copy)] pub struct K4(pub u8, pub u64, pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R5(pub u8, pub u64, pub u64, pub u64, pub u8, pub [u8; 0]); // size 8 fields ((0, 1), (8, 8), (16, 8), (24, 8), (32, 1))
    #[derive(Clone)] pub struct N5(pub u8, pub u64, pub u64, pub u64, pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C5(pub u8, pub u64, pub u64, pub u64, pub u8);
    #[derive(Clone, Copy)] pub struct K5(pub u8, pub u64, pub u64, pub u64, pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R6(pub u32, pub [u8; 0]); // size 8 fields ((0, 4),)
    #[derive(Clone)] pub struct N6(pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C6(pub u32);
    #[derive(Clone, Copy)] pub struct K6(pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R7(pub u32, pub u64, pub [u8; 0]); // size 8 fields ((0, 4), (8, 8))
    #[derive(Clone)] pub struct N7(pub u32, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C7(pub u32, pub u64);
    #[derive(Clone, Copy)] pub struct K7(pub u32, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R8(pub u32, pub u64, pub u32, pub u32, pub [u8; 0]); // size 8 fields ((0, 4), (8, 8), (16, 4), (20, 4))
    #[derive(Clone)] pub struct N8(pub u32, pub u64, pub u32, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C8(pub u32, pub u64, pub u32, pub u32);
    #[derive(Clone, Copy)] pub struct K8(pub u32, pub u64, pub u32, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R9(pub u64, pub [u8; 0]); // size 8 fields ((0, 8),)
    #[derive(Clone)] pub struct N9(pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C9(pub u64);
    #[derive(Clone, Copy)] pub struct K9(pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R10(pub u64, pub u32, pub [u8; 0]); // size 8 fields ((0, 8), (8, 4))
    #[derive(Clone)] pub struct N10(pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C10(pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K10(pub u64, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R11(pub u64, pub u64, pub [u8; 0]); // size 8 fields ((0, 8), (8, 8))
    #[derive(Clone)] pub struct N11(pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C11(pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K11(pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R12(pub u64, pub u64, pub u64, pub [u8; 0]); // size 8 fields ((0, 8), (8, 8), (16, 8))
    #[derive(Clone)] pub struct N12(pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C12(pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K12(pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R13(pub u64, pub u64, pub u64, pub u64, pub u8, pub [u8; 0]); // size 8 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 1))
    #[derive(Clone)] pub struct N13(pub u64, pub u64, pub u64, pub u64, pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C13(pub u64, pub u64, pub u64, pub u64, pub u8);
    #[derive(Clone, Copy)] pub struct K13(pub u64, pub u64, pub u64, pub u64, pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R14(pub u64, pub u64, pub u64, pub u64, pub u32, pub [u8; 0]); // size 8 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 4))
    #[derive(Clone)] pub struct N14(pub u64, pub u64, pub u64, pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C14(pub u64, pub u64, pub u64, pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K14(pub u64, pub u64, pub u64, pub u64, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R15(pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 8 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8))
    #[derive(Clone)] pub struct N15(pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C15(pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K15(pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R16(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 8 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8))
    #[derive(Clone)] pub struct N16(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C16(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K16(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R17(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub u8, pub [u8; 0]); // size 8 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8), (64, 2), (66, 1))
    #[derive(Clone)] pub struct N17(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C17(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub u8);
    #[derive(Clone, Copy)] pub struct K17(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R18(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 8 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8), (64, 8))
    #[derive(Clone)] pub struct N18(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C18(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K18(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R19(pub f64, pub [u8; 0]); // size 16 fields ((0, -8),)
    #[derive(Clone)] pub struct N19(pub f64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C19(pub f64);
    #[derive(Clone, Copy)] pub struct K19(pub f64);
    #[repr(C)] #[derive(Clone)] pub struct R20(pub u8, pub [u8; 0]); // size 16 fields ((0, 1),)
    #[derive(Clone)] pub struct N20(pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C20(pub u8);
    #[derive(Clone, Copy)] pub struct K20(pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R21(pub u64, pub [u8; 0]); // size 16 fields ((0, 8),)
    #[derive(Clone)] pub struct N21(pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C21(pub u64);
    #[derive(Clone, Copy)] pub struct K21(pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R22(pub u64, pub u32, pub [u8; 0]); // size 16 fields ((0, 8), (8, 4))
    #[derive(Clone)] pub struct N22(pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C22(pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K22(pub u64, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R23(pub u64, pub u64, pub [u8; 0]); // size 16 fields ((0, 8), (8, 8))
    #[derive(Clone)] pub struct N23(pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C23(pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K23(pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R24(pub u64, pub u64, pub u64, pub [u8; 0]); // size 16 fields ((0, 8), (8, 8), (16, 8))
    #[derive(Clone)] pub struct N24(pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C24(pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K24(pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R25(pub u64, pub u64, pub u64, pub u32, pub [u8; 0]); // size 16 fields ((0, 8), (8, 8), (16, 8), (24, 4))
    #[derive(Clone)] pub struct N25(pub u64, pub u64, pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C25(pub u64, pub u64, pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K25(pub u64, pub u64, pub u64, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R26(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 16 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8))
    #[derive(Clone)] pub struct N26(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C26(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K26(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R27(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub [u8; 0]); // size 16 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8), (64, 8), (72, -8))
    #[derive(Clone)] pub struct N27(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C27(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone, Copy)] pub struct K27(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[repr(C)] #[derive(Clone)] pub struct R28(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 16 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8), (64, 8), (72, 8))
    #[derive(Clone)] pub struct N28(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C28(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K28(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R29(pub f64, pub u64, pub u64, pub f64, pub [u8; 0]); // size 32 fields ((0, -8), (8, 8), (16, 8), (24, -8))
    #[derive(Clone)] pub struct N29(pub f64, pub u64, pub u64, pub f64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C29(pub f64, pub u64, pub u64, pub f64);
    #[derive(Clone, Copy)] pub struct K29(pub f64, pub u64, pub u64, pub f64);
    #[repr(C)] #[derive(Clone)] pub struct R30(pub u8, pub [u8; 0]); // size 32 fields ((0, 1),)
    #[derive(Clone)] pub struct N30(pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C30(pub u8);
    #[derive(Clone, Copy)] pub struct K30(pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R31(pub u64, pub u8, pub u64, pub u8, pub [u8; 0]); // size 32 fields ((0, 8), (8, 1), (16, 8), (24, 1))
    #[derive(Clone)] pub struct N31(pub u64, pub u8, pub u64, pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C31(pub u64, pub u8, pub u64, pub u8);
    #[derive(Clone, Copy)] pub struct K31(pub u64, pub u8, pub u64, pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R32(pub u64, pub u32, pub u64, pub u32, pub [u8; 0]); // size 32 fields ((0, 8), (8, 4), (16, 8), (24, 4))
    #[derive(Clone)] pub struct N32(pub u64, pub u32, pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C32(pub u64, pub u32, pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K32(pub u64, pub u32, pub u64, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R33(pub u64, pub u64, pub [u8; 0]); // size 32 fields ((0, 8), (8, 8))
    #[derive(Clone)] pub struct N33(pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C33(pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K33(pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R34(pub u64, pub u64, pub u8, pub u64, pub u64, pub [u8; 0]); // size 32 fields ((0, 8), (8, 8), (16, 1), (24, 8), (32, 8))
    #[derive(Clone)] pub struct N34(pub u64, pub u64, pub u8, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C34(pub u64, pub u64, pub u8, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K34(pub u64, pub u64, pub u8, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R35(pub u64, pub u64, pub u8, pub u64, pub u64, pub f64, pub u64, pub u16, pub u8, pub u64, pub u64, pub u64, pub u32, pub [u8; 0]); // size 32 fields ((0, 8), (8, 8), (16, 1), (24, 8), (32, 8), (40, -8), (48, 8), (56, 2), (58, 1), (64, 8), (72, 8), (80, 8), (88, 4))
    #[derive(Clone)] pub struct N35(pub u64, pub u64, pub u8, pub u64, pub u64, pub f64, pub u64, pub u16, pub u8, pub u64, pub u64, pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C35(pub u64, pub u64, pub u8, pub u64, pub u64, pub f64, pub u64, pub u16, pub u8, pub u64, pub u64, pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K35(pub u64, pub u64, pub u8, pub u64, pub u64, pub f64, pub u64, pub u16, pub u8, pub u64, pub u64, pub u64, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R36(pub u64, pub u64, pub u64, pub [u8; 0]); // size 32 fields ((0, 8), (8, 8), (16, 8))
    #[derive(Clone)] pub struct N36(pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C36(pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K36(pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R37(pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 32 fields ((0, 8), (8, 8), (16, 8), (24, 8))
    #[derive(Clone)] pub struct N37(pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C37(pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K37(pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R38(pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 32 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8))
    #[derive(Clone)] pub struct N38(pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C38(pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K38(pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R39(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 32 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8), (64, 8), (72, 8), (80, 8), (88, 8))
    #[derive(Clone)] pub struct N39(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C39(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K39(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R40(pub u8, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16, pub u8, pub [u8; 0]); // size 56 fields ((0, 1), (8, 8), (16, 8), (24, 8), (32, 8), (40, -8), (48, 2), (50, 1))
    #[derive(Clone)] pub struct N40(pub u8, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16, pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C40(pub u8, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16, pub u8);
    #[derive(Clone, Copy)] pub struct K40(pub u8, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16, pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R41(pub u8, pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub u8, pub [u8; 0]); // size 56 fields ((0, 1), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 2), (50, 1))
    #[derive(Clone)] pub struct N41(pub u8, pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C41(pub u8, pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub u8);
    #[derive(Clone, Copy)] pub struct K41(pub u8, pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R42(pub u64, pub u32, pub u64, pub f64, pub u64, pub u64, pub u32, pub [u8; 0]); // size 56 fields ((0, 8), (8, 4), (16, 8), (24, -8), (32, 8), (40, 8), (48, 4))
    #[derive(Clone)] pub struct N42(pub u64, pub u32, pub u64, pub f64, pub u64, pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C42(pub u64, pub u32, pub u64, pub f64, pub u64, pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K42(pub u64, pub u32, pub u64, pub f64, pub u64, pub u64, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R43(pub u64, pub u64, pub u64, pub f64, pub u64, pub u64, pub u32, pub [u8; 0]); // size 56 fields ((0, 8), (8, 8), (16, 8), (24, -8), (32, 8), (40, 8), (48, 4))
    #[derive(Clone)] pub struct N43(pub u64, pub u64, pub u64, pub f64, pub u64, pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C43(pub u64, pub u64, pub u64, pub f64, pub u64, pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K43(pub u64, pub u64, pub u64, pub f64, pub u64, pub u64, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R44(pub u64, pub u64, pub u64, pub u8, pub u64, pub u64, pub u8, pub [u8; 0]); // size 56 fields ((0, 8), (8, 8), (16, 8), (24, 1), (32, 8), (40, 8), (48, 1))
    #[derive(Clone)] pub struct N44(pub u64, pub u64, pub u64, pub u8, pub u64, pub u64, pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C44(pub u64, pub u64, pub u64, pub u8, pub u64, pub u64, pub u8);
    #[derive(Clone, Copy)] pub struct K44(pub u64, pub u64, pub u64, pub u8, pub u64, pub u64, pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R45(pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16, pub u8, pub [u8; 0]); // size 56 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, -8), (48, 2), (50, 1))
    #[derive(Clone)] pub struct N45(pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16, pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C45(pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16, pub u8);
    #[derive(Clone, Copy)] pub struct K45(pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16, pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R46(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 56 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8))
    #[derive(Clone)] pub struct N46(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C46(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K46(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R47(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u8, pub [u8; 0]); // size 56 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 1))
    #[derive(Clone)] pub struct N47(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u8); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C47(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u8);
    #[derive(Clone, Copy)] pub struct K47(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u8);
    #[repr(C)] #[derive(Clone)] pub struct R48(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 56 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8))
    #[derive(Clone)] pub struct N48(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C48(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K48(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R49(pub u64, pub u64, pub u32, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 64 fields ((0, 8), (8, 8), (16, 4), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8))
    #[derive(Clone)] pub struct N49(pub u64, pub u64, pub u32, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C49(pub u64, pub u64, pub u32, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K49(pub u64, pub u64, pub u32, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R50(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 64 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8))
    #[derive(Clone)] pub struct N50(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C50(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K50(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R51(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 64 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8))
    #[derive(Clone)] pub struct N51(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C51(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K51(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R52(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 104 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8), (64, 8))
    #[derive(Clone)] pub struct N52(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C52(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K52(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R53(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub [u8; 0]); // size 104 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8), (64, 8), (72, 8), (80, 8), (88, 8), (96, 8))
    #[derive(Clone)] pub struct N53(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C53(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone, Copy)] pub struct K53(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[repr(C)] #[derive(Clone)] pub struct R54(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32, pub [u8; 0]); // size 120 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 4))
    #[derive(Clone)] pub struct N54(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C54(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K54(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R55(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32, pub [u8; 0]); // size 120 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8), (64, 8), (72, 8), (80, 8), (88, 8), (96, 8), (104, 8), (112, 4))
    #[derive(Clone)] pub struct N55(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C55(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K55(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32);
    #[repr(C)] #[derive(Clone)] pub struct R56(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32, pub [u8; 0]); // size 184 fields ((0, 8), (8, 8), (16, 8), (24, 8), (32, 8), (40, 8), (48, 8), (56, 8), (64, 8), (72, 8), (80, 8), (88, 8), (96, 8), (104, 8), (112, 8), (120, 8), (128, 8), (136, 8), (144, 8), (152, 8), (160, 8), (168, 8), (176, 4))
    #[derive(Clone)] pub struct N56(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32); // native order
    #[repr(C)] #[derive(Clone, Copy)] pub struct C56(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32);
    #[derive(Clone, Copy)] pub struct K56(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32);
    #[derive(Clone)] pub struct Z0(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z1(pub [u8; 0], pub u64, pub u64, pub u64, pub u8, pub u64);
    #[derive(Clone)] pub struct Z2(pub [u8; 0], pub u64, pub u64, pub u8, pub u64, pub u64);
    #[derive(Clone)] pub struct Z3(pub [u8; 0], pub u64, pub u8, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z4(pub [u8; 0], pub u8, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z5(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u8);
    #[derive(Clone)] pub struct Z6(pub [u8; 0], pub bool, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z7(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub bool);
    #[derive(Clone)] pub struct Z8(pub [u8; 0], pub u64, pub bool, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z9(pub [u8; 0], pub u64, pub u64, pub bool, pub u64, pub u64);
    #[derive(Clone)] pub struct Z10(pub [u8; 0], pub u64, pub u64, pub u64, pub bool, pub u64);
    #[derive(Clone)] pub struct Z11(pub [u8; 0], pub u64, pub u64, pub u32);
    #[derive(Clone)] pub struct Z12(pub [u8; 0], pub u64, pub u32, pub u64);
    #[derive(Clone)] pub struct Z13(pub [u8; 0], pub u32, pub u64, pub u64);
    #[derive(Clone)] pub struct Z14(pub [u8; 0], pub u32, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z15(pub [u8; 0], pub u64, pub u64, pub u32, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z16(pub [u8; 0], pub u64, pub u64, pub u64, pub u32, pub u64, pub u64);
    #[derive(Clone)] pub struct Z17(pub [u8; 0], pub u64, pub u32, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z18(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u32, pub u64);
    #[derive(Clone)] pub struct Z19(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u32);
    #[derive(Clone)] pub struct Z20(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z21(pub [u8; 0], pub u64, pub u64, pub u64, pub f64, pub u64, pub u32, pub u64);
    #[derive(Clone)] pub struct Z22(pub [u8; 0], pub u32, pub u64, pub u64, pub u64, pub f64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z23(pub [u8; 0], pub u64, pub u32, pub u64, pub u64, pub f64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z24(pub [u8; 0], pub u64, pub u64, pub u64, pub u32, pub f64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z25(pub [u8; 0], pub u64, pub u64, pub u64, pub f64, pub u64, pub u64, pub u32);
    #[derive(Clone)] pub struct Z26(pub [u8; 0], pub u64, pub u64, pub u32, pub u64, pub f64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z27(pub [u8; 0], pub u64, pub u64, pub u64, pub f64, pub u32, pub u64, pub u64);
    #[derive(Clone)] pub struct Z28(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z29(pub [u8; 0], pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z30(pub [u8; 0], pub u16, pub u64, pub u64, pub u64, pub u64, pub u8, pub u64, pub f64);
    #[derive(Clone)] pub struct Z31(pub [u8; 0], pub u64, pub u8, pub u64, pub u64, pub u16, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z32(pub [u8; 0], pub u64, pub u16, pub u64, pub u8, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z33(pub [u8; 0], pub u16, pub u64, pub u64, pub u64, pub u8, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z34(pub [u8; 0], pub u64, pub u64, pub u64, pub u16, pub u64, pub u64, pub u8, pub f64);
    #[derive(Clone)] pub struct Z35(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u8, pub u16, pub f64);
    #[derive(Clone)] pub struct Z36(pub [u8; 0], pub u8, pub u16, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z37(pub [u8; 0], pub u64, pub u64, pub u64, pub u8, pub u64, pub u64, pub u16, pub f64);
    #[derive(Clone)] pub struct Z38(pub [u8; 0], pub u64, pub u8, pub u16, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z39(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub u8, pub u16);
    #[derive(Clone)] pub struct Z40(pub [u8; 0], pub u16, pub u64, pub u64, pub u8, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z41(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u16, pub u64, pub f64, pub u8);
    #[derive(Clone)] pub struct Z42(pub [u8; 0], pub u8, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16);
    #[derive(Clone)] pub struct Z43(pub [u8; 0], pub u64, pub u64, pub u16, pub u64, pub u64, pub u8, pub u64, pub f64);
    #[derive(Clone)] pub struct Z44(pub [u8; 0], pub u64, pub u16, pub u64, pub u64, pub u64, pub u64, pub u8, pub f64);
    #[derive(Clone)] pub struct Z45(pub [u8; 0], pub u64, pub u64, pub u64, pub u8, pub u64, pub u16, pub u64, pub f64);
    #[derive(Clone)] pub struct Z46(pub [u8; 0], pub u8, pub u64, pub u16, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z47(pub [u8; 0], pub u64, pub u64, pub u8, pub u64, pub u64, pub u64, pub f64, pub u16);
    #[derive(Clone)] pub struct Z48(pub [u8; 0], pub u64, pub u64, pub u16, pub u64, pub u8, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z49(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u16, pub u8, pub u64, pub f64);
    #[derive(Clone)] pub struct Z50(pub [u8; 0], pub u64, pub u64, pub u64, pub u16, pub u64, pub u64, pub f64, pub u8);
    #[derive(Clone)] pub struct Z51(pub [u8; 0], pub u8, pub u64, pub u64, pub u16, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z52(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u8, pub u64, pub u16, pub f64);
    #[derive(Clone)] pub struct Z53(pub [u8; 0], pub u64, pub u64, pub u16, pub u8, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z54(pub [u8; 0], pub u64, pub u64, pub u16, pub u64, pub u64, pub u64, pub u8, pub f64);
    #[derive(Clone)] pub struct Z55(pub [u8; 0], pub u64, pub u64, pub u64, pub u16, pub u8, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z56(pub [u8; 0], pub u16, pub u64, pub u8, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z57(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub u8, pub f64);
    #[derive(Clone)] pub struct Z58(pub [u8; 0], pub u64, pub u64, pub u8, pub u16, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z59(pub [u8; 0], pub u16, pub u8, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z60(pub [u8; 0], pub u8, pub u64, pub u64, pub u64, pub u16, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z61(pub [u8; 0], pub u64, pub u64, pub u8, pub u64, pub u16, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z62(pub [u8; 0], pub u64, pub u8, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16);
    #[derive(Clone)] pub struct Z63(pub [u8; 0], pub u64, pub u64, pub u8, pub u64, pub u64, pub u64, pub u16, pub f64);
    #[derive(Clone)] pub struct Z64(pub [u8; 0], pub u64, pub u64, pub u64, pub u8, pub u64, pub u64, pub f64, pub u16);
    #[derive(Clone)] pub struct Z65(pub [u8; 0], pub u16, pub u64, pub u64, pub u64, pub u64, pub u64, pub u8, pub f64);
    #[derive(Clone)] pub struct Z66(pub [u8; 0], pub u8, pub u64, pub u64, pub u64, pub u64, pub u16, pub u64, pub f64);
    #[derive(Clone)] pub struct Z67(pub [u8; 0], pub u8, pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub f64);
    #[derive(Clone)] pub struct Z68(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u8, pub u16, pub u64, pub f64);
    #[derive(Clone)] pub struct Z69(pub [u8; 0], pub u64, pub u64, pub u16, pub u64, pub u64, pub u64, pub f64, pub u8);
    #[derive(Clone)] pub struct Z70(pub [u8; 0], pub u64, pub u16, pub u64, pub u64, pub u64, pub u64, pub f64, pub u8);
    #[derive(Clone)] pub struct Z71(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u8, pub f64, pub u16);
    #[derive(Clone)] pub struct Z72(pub [u8; 0], pub u64, pub u16, pub u64, pub u64, pub u8, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z73(pub [u8; 0], pub u64, pub u16, pub u8, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z74(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u16, pub u64, pub u8, pub f64);
    #[derive(Clone)] pub struct Z75(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16, pub u8);
    #[derive(Clone)] pub struct Z76(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub f64, pub u8);
    #[derive(Clone)] pub struct Z77(pub [u8; 0], pub u64, pub u64, pub u64, pub u16, pub u64, pub u8, pub u64, pub f64);
    #[derive(Clone)] pub struct Z78(pub [u8; 0], pub u64, pub u8, pub u64, pub u64, pub u64, pub u16, pub u64, pub f64);
    #[derive(Clone)] pub struct Z79(pub [u8; 0], pub u64, pub u8, pub u64, pub u64, pub u64, pub u64, pub u16, pub f64);
    #[derive(Clone)] pub struct Z80(pub [u8; 0], pub u64, pub u64, pub u8, pub u64, pub u64, pub u16, pub u64, pub f64);
    #[derive(Clone)] pub struct Z81(pub [u8; 0], pub u64, pub u64, pub u64, pub u8, pub u16, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z82(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u8, pub u64, pub f64, pub u16);
    #[derive(Clone)] pub struct Z83(pub [u8; 0], pub u64, pub u16, pub u64, pub u64, pub u64, pub u8, pub u64, pub f64);
    #[derive(Clone)] pub struct Z84(pub [u8; 0], pub u64, pub u8, pub u64, pub u16, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z85(pub [u8; 0], pub u16, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub u8);
    #[derive(Clone)] pub struct Z86(pub [u8; 0], pub u64, pub u64, pub bool, pub u64, pub u64, pub u64, pub u16, pub f64);
    #[derive(Clone)] pub struct Z87(pub [u8; 0], pub u64, pub u64, pub u16, pub bool, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z88(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub bool, pub u64, pub f64, pub u16);
    #[derive(Clone)] pub struct Z89(pub [u8; 0], pub u64, pub bool, pub u16, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z90(pub [u8; 0], pub u64, pub bool, pub u64, pub u64, pub u64, pub u64, pub u16, pub f64);
    #[derive(Clone)] pub struct Z91(pub [u8; 0], pub u64, pub u64, pub u64, pub u16, pub u64, pub u64, pub bool, pub f64);
    #[derive(Clone)] pub struct Z92(pub [u8; 0], pub u16, pub u64, pub u64, pub u64, pub bool, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z93(pub [u8; 0], pub u16, pub u64, pub u64, pub u64, pub u64, pub bool, pub u64, pub f64);
    #[derive(Clone)] pub struct Z94(pub [u8; 0], pub u16, pub u64, pub bool, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z95(pub [u8; 0], pub bool, pub u64, pub u64, pub u64, pub u16, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z96(pub [u8; 0], pub u64, pub u64, pub bool, pub u64, pub u64, pub u16, pub u64, pub f64);
    #[derive(Clone)] pub struct Z97(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub bool, pub u16);
    #[derive(Clone)] pub struct Z98(pub [u8; 0], pub bool, pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub f64);
    #[derive(Clone)] pub struct Z99(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub bool, pub f64, pub u16);
    #[derive(Clone)] pub struct Z100(pub [u8; 0], pub u64, pub u16, pub u64, pub u64, pub u64, pub bool, pub u64, pub f64);
    #[derive(Clone)] pub struct Z101(pub [u8; 0], pub u64, pub u64, pub u16, pub u64, pub u64, pub bool, pub u64, pub f64);
    #[derive(Clone)] pub struct Z102(pub [u8; 0], pub u64, pub bool, pub u64, pub u64, pub u64, pub u16, pub u64, pub f64);
    #[derive(Clone)] pub struct Z103(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub bool, pub u64, pub u16, pub f64);
    #[derive(Clone)] pub struct Z104(pub [u8; 0], pub u16, pub u64, pub u64, pub bool, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z105(pub [u8; 0], pub u64, pub u64, pub bool, pub u64, pub u16, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z106(pub [u8; 0], pub u64, pub u64, pub bool, pub u16, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z107(pub [u8; 0], pub u64, pub u64, pub u64, pub u16, pub u64, pub bool, pub u64, pub f64);
    #[derive(Clone)] pub struct Z108(pub [u8; 0], pub u64, pub u64, pub u16, pub u64, pub u64, pub u64, pub f64, pub bool);
    #[derive(Clone)] pub struct Z109(pub [u8; 0], pub u64, pub u16, pub u64, pub u64, pub u64, pub u64, pub f64, pub bool);
    #[derive(Clone)] pub struct Z110(pub [u8; 0], pub u64, pub u64, pub u64, pub bool, pub u64, pub u64, pub f64, pub u16);
    #[derive(Clone)] pub struct Z111(pub [u8; 0], pub u64, pub u64, pub u16, pub u64, pub bool, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z112(pub [u8; 0], pub u64, pub u64, pub u64, pub bool, pub u64, pub u64, pub u16, pub f64);
    #[derive(Clone)] pub struct Z113(pub [u8; 0], pub bool, pub u64, pub u64, pub u64, pub u64, pub u16, pub u64, pub f64);
    #[derive(Clone)] pub struct Z114(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16, pub bool);
    #[derive(Clone)] pub struct Z115(pub [u8; 0], pub bool, pub u16, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z116(pub [u8; 0], pub u64, pub u16, pub u64, pub bool, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z117(pub [u8; 0], pub u64, pub u16, pub u64, pub u64, pub u64, pub u64, pub bool, pub f64);
    #[derive(Clone)] pub struct Z118(pub [u8; 0], pub u64, pub u64, pub u16, pub u64, pub u64, pub u64, pub bool, pub f64);
    #[derive(Clone)] pub struct Z119(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub f64, pub bool);
    #[derive(Clone)] pub struct Z120(pub [u8; 0], pub u16, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub bool);
    #[derive(Clone)] pub struct Z121(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u16, pub bool, pub f64);
    #[derive(Clone)] pub struct Z122(pub [u8; 0], pub u64, pub bool, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16);
    #[derive(Clone)] pub struct Z123(pub [u8; 0], pub u64, pub u64, pub bool, pub u64, pub u64, pub u64, pub f64, pub u16);
    #[derive(Clone)] pub struct Z124(pub [u8; 0], pub u64, pub bool, pub u64, pub u16, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z125(pub [u8; 0], pub bool, pub u64, pub u16, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z126(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub bool, pub u16, pub f64);
    #[derive(Clone)] pub struct Z127(pub [u8; 0], pub u16, pub u64, pub u64, pub u64, pub u64, pub u64, pub bool, pub f64);
    #[derive(Clone)] pub struct Z128(pub [u8; 0], pub bool, pub u64, pub u64, pub u16, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z129(pub [u8; 0], pub u64, pub u64, pub u64, pub bool, pub u64, pub u16, pub u64, pub f64);
    #[derive(Clone)] pub struct Z130(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub bool, pub u16, pub u64, pub f64);
    #[derive(Clone)] pub struct Z131(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u16, pub bool, pub u64, pub f64);
    #[derive(Clone)] pub struct Z132(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u16, pub u64, pub f64, pub bool);
    #[derive(Clone)] pub struct Z133(pub [u8; 0], pub u16, pub bool, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z134(pub [u8; 0], pub u64, pub u16, pub bool, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z135(pub [u8; 0], pub bool, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64, pub u16);
    #[derive(Clone)] pub struct Z136(pub [u8; 0], pub u64, pub u64, pub u64, pub u16, pub bool, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z137(pub [u8; 0], pub u64, pub u16, pub u64, pub u64, pub bool, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z138(pub [u8; 0], pub u64, pub bool, pub u64, pub u64, pub u16, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z139(pub [u8; 0], pub u64, pub u64, pub u64, pub bool, pub u16, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z140(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u16, pub u64, pub bool, pub f64);
    #[derive(Clone)] pub struct Z141(pub [u8; 0], pub u64, pub u64, pub u64, pub u16, pub u64, pub u64, pub f64, pub bool);
    #[derive(Clone)] pub struct Z142(pub [u8; 0], pub u64, pub u64, pub u64, pub f64, pub u64, pub u32);
    #[derive(Clone)] pub struct Z143(pub [u8; 0], pub u64, pub u64, pub u64, pub f64, pub u32, pub u64);
    #[derive(Clone)] pub struct Z144(pub [u8; 0], pub u32, pub u64, pub u64, pub u64, pub f64, pub u64);
    #[derive(Clone)] pub struct Z145(pub [u8; 0], pub u64, pub u64, pub u64, pub u32, pub f64, pub u64);
    #[derive(Clone)] pub struct Z146(pub [u8; 0], pub u64, pub u64, pub u32, pub u64, pub f64, pub u64);
    #[derive(Clone)] pub struct Z147(pub [u8; 0], pub u64, pub u32, pub u64, pub u64, pub f64, pub u64);
    #[derive(Clone)] pub struct Z148(pub [u8; 0], pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z149(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z150(pub [u8; 0], pub u64, pub u8);
    #[derive(Clone)] pub struct Z151(pub [u8; 0], pub u8, pub u64);
    #[derive(Clone)] pub struct Z152(pub [u8; 0], pub bool, pub u64);
    #[derive(Clone)] pub struct Z153(pub [u8; 0], pub u64, pub bool);
    #[derive(Clone)] pub struct Z154(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub f64);
    #[derive(Clone)] pub struct Z155(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z156(pub [u8; 0], pub u64, pub f64);
    #[derive(Clone)] pub struct Z157(pub [u8; 0], pub u32, pub u8, pub u8, pub u64, pub u64);
    #[derive(Clone)] pub struct Z158(pub [u8; 0], pub u8, pub u8, pub u32, pub u64, pub u64);
    #[derive(Clone)] pub struct Z159(pub [u8; 0], pub u8, pub u64, pub u64, pub u32, pub u8);
    #[derive(Clone)] pub struct Z160(pub [u8; 0], pub u32, pub u64, pub u64, pub u8, pub u8);
    #[derive(Clone)] pub struct Z161(pub [u8; 0], pub u64, pub u64, pub u32, pub u8, pub u8);
    #[derive(Clone)] pub struct Z162(pub [u8; 0], pub bool, pub u8, pub u32, pub u64, pub u64);
    #[derive(Clone)] pub struct Z163(pub [u8; 0], pub u32, pub u64, pub u64, pub u8, pub bool);
    #[derive(Clone)] pub struct Z164(pub [u8; 0], pub u64, pub u64, pub u32, pub u8, pub bool);
    #[derive(Clone)] pub struct Z165(pub [u8; 0], pub u32, pub u8, pub bool, pub u64, pub u64);
    #[derive(Clone)] pub struct Z166(pub [u8; 0], pub bool, pub u64, pub u64, pub u32, pub u8);
    #[derive(Clone)] pub struct Z167(pub [u8; 0], pub u8, pub bool, pub u32, pub u64, pub u64);
    #[derive(Clone)] pub struct Z168(pub [u8; 0], pub u32, pub bool, pub u8, pub u64, pub u64);
    #[derive(Clone)] pub struct Z169(pub [u8; 0], pub bool, pub u32, pub u8, pub u64, pub u64);
    #[derive(Clone)] pub struct Z170(pub [u8; 0], pub u8, pub u32, pub bool, pub u64, pub u64);
    #[derive(Clone)] pub struct Z171(pub [u8; 0], pub u8, pub u64, pub u64, pub u32, pub bool);
    #[derive(Clone)] pub struct Z172(pub [u8; 0], pub bool, pub bool, pub u32, pub u64, pub u64);
    #[derive(Clone)] pub struct Z173(pub [u8; 0], pub u32, pub bool, pub bool, pub u64, pub u64);
    #[derive(Clone)] pub struct Z174(pub [u8; 0], pub bool, pub u64, pub u64, pub u32, pub bool);
    #[derive(Clone)] pub struct Z175(pub [u8; 0], pub u32, pub u64, pub u64, pub bool, pub bool);
    #[derive(Clone)] pub struct Z176(pub [u8; 0], pub u64, pub u64, pub u32, pub bool, pub bool);
    #[derive(Clone)] pub struct Z177(pub [u8; 0], pub u32, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
    #[derive(Clone)] pub struct Z178(pub [u8; 0], pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u32);
}
use standin::*;
#[inline(never)] pub fn dq_ext_slice<T: Clone>(d: &mut VecDeque<T>, s: &[T]) { d.extend(s.iter().cloned()) }
#[inline(never)] pub fn dq_ext_dq<T: Clone>(d: &mut VecDeque<T>, s: &VecDeque<T>) { d.extend(s.iter().cloned()) }
pub fn pin<T: Clone + 'static>() {
    bb(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
    bb(dq_ext_dq::<T> as fn(&mut VecDeque<T>, &VecDeque<T>));
    bb(dq_ext_slice::<T> as fn(&mut VecDeque<T>, &[T]));
}
pub fn run_all(n: usize) -> usize {
    pin::<(String, u8)>();
    pin::<(u8, String)>();
    pin::<(String, bool)>();
    pin::<(bool, String)>();
    pin::<(String, u16)>();
    pin::<(u16, String)>();
    pin::<(String, u32)>();
    pin::<(u32, String)>();
    pin::<(String, u64)>();
    pin::<(u64, String)>();
    pin::<(String, f64)>();
    pin::<(f64, String)>();
    pin::<(String, i64)>();
    pin::<(i64, String)>();
    pin::<(String, usize)>();
    pin::<(usize, String)>();
    pin::<(String, u8, u8)>();
    pin::<(u8, u8, String)>();
    pin::<(u8, String, u8)>();
    pin::<(String, u8, u16)>();
    pin::<(u8, u16, String)>();
    pin::<(u8, String, u16)>();
    pin::<(String, u8, u32)>();
    pin::<(u8, u32, String)>();
    pin::<(u8, String, u32)>();
    pin::<(String, u8, u64)>();
    pin::<(u8, u64, String)>();
    pin::<(u8, String, u64)>();
    pin::<(String, u8, f64)>();
    pin::<(u8, f64, String)>();
    pin::<(u8, String, f64)>();
    pin::<(String, u16, u16)>();
    pin::<(u16, u16, String)>();
    pin::<(u16, String, u16)>();
    pin::<(String, u16, u32)>();
    pin::<(u16, u32, String)>();
    pin::<(u16, String, u32)>();
    pin::<(String, u16, u64)>();
    pin::<(u16, u64, String)>();
    pin::<(u16, String, u64)>();
    pin::<(String, u16, f64)>();
    pin::<(u16, f64, String)>();
    pin::<(u16, String, f64)>();
    pin::<(String, u32, u32)>();
    pin::<(u32, u32, String)>();
    pin::<(u32, String, u32)>();
    pin::<(String, u32, u64)>();
    pin::<(u32, u64, String)>();
    pin::<(u32, String, u64)>();
    pin::<(String, u32, f64)>();
    pin::<(u32, f64, String)>();
    pin::<(u32, String, f64)>();
    pin::<(String, u64, u64)>();
    pin::<(u64, u64, String)>();
    pin::<(u64, String, u64)>();
    pin::<(String, u64, f64)>();
    pin::<(u64, f64, String)>();
    pin::<(u64, String, f64)>();
    pin::<(String, f64, f64)>();
    pin::<(f64, f64, String)>();
    pin::<(f64, String, f64)>();
    pin::<(String, String, u8)>();
    pin::<(u8, String, String)>();
    pin::<(String, u8, String)>();
    pin::<(String, String, bool)>();
    pin::<(bool, String, String)>();
    pin::<(String, bool, String)>();
    pin::<(String, String, u32)>();
    pin::<(u32, String, String)>();
    pin::<(String, u32, String)>();
    pin::<(String, String, u64)>();
    pin::<(u64, String, String)>();
    pin::<(String, u64, String)>();
    pin::<(String, String, f64)>();
    pin::<(f64, String, String)>();
    pin::<(String, f64, String)>();
    pin::<(String, String)>();
    pin::<(String, String, String)>();
    pin::<(String, u64, u64, u64)>();
    pin::<(String, u64, u64, u8)>();
    pin::<(String, Option<u64>)>();
    pin::<(Option<u64>, String)>();
    pin::<(String, Option<String>)>();
    pin::<(Option<String>, u8)>();
    pin::<(Option<String>, u64)>();
    pin::<(String, [u64; 2])>();
    pin::<(String, [u64; 4])>();
    pin::<(String, Option<u32>)>();
    pin::<(String, u64, u8)>();
    pin::<(String, u64, u32)>();
    pin::<Option<String>>();
    pin::<Option<Vec<u8>>>();
    pin::<(Vec<u8>, u8)>();
    pin::<(u8, Vec<u8>)>();
    pin::<(Vec<u8>, bool)>();
    pin::<(bool, Vec<u8>)>();
    pin::<(Vec<u8>, u32)>();
    pin::<(u32, Vec<u8>)>();
    pin::<(Vec<u8>, u64)>();
    pin::<(u64, Vec<u8>)>();
    pin::<(Vec<u8>, Vec<u8>)>();
    pin::<(String, Vec<u8>)>();
    pin::<(Vec<u8>, String)>();
    pin::<Vec<u8>>();
    pin::<(Vec<u64>, u8)>();
    pin::<(u8, Vec<u64>)>();
    pin::<(Vec<u64>, bool)>();
    pin::<(bool, Vec<u64>)>();
    pin::<(Vec<u64>, u32)>();
    pin::<(u32, Vec<u64>)>();
    pin::<(Vec<u64>, u64)>();
    pin::<(u64, Vec<u64>)>();
    pin::<(Vec<u64>, Vec<u64>)>();
    pin::<(String, Vec<u64>)>();
    pin::<(Vec<u64>, String)>();
    pin::<Vec<u64>>();
    pin::<(Vec<u32>, u8)>();
    pin::<(u8, Vec<u32>)>();
    pin::<(Vec<u32>, bool)>();
    pin::<(bool, Vec<u32>)>();
    pin::<(Vec<u32>, u32)>();
    pin::<(u32, Vec<u32>)>();
    pin::<(Vec<u32>, u64)>();
    pin::<(u64, Vec<u32>)>();
    pin::<(Vec<u32>, Vec<u32>)>();
    pin::<(String, Vec<u32>)>();
    pin::<(Vec<u32>, String)>();
    pin::<Vec<u32>>();
    pin::<(&'static str, u8)>();
    pin::<(u8, &'static str)>();
    pin::<(&'static str, bool)>();
    pin::<(bool, &'static str)>();
    pin::<(&'static str, u32)>();
    pin::<(u32, &'static str)>();
    pin::<(&'static str, u64)>();
    pin::<(u64, &'static str)>();
    pin::<(&'static str, f64)>();
    pin::<(f64, &'static str)>();
    pin::<(u8, u8, &'static str)>();
    pin::<(&'static str, u8, u8)>();
    pin::<(u8, u32, &'static str)>();
    pin::<(&'static str, u8, u32)>();
    pin::<(u8, u64, &'static str)>();
    pin::<(&'static str, u8, u64)>();
    pin::<(u32, u32, &'static str)>();
    pin::<(&'static str, u32, u32)>();
    pin::<(u32, u64, &'static str)>();
    pin::<(&'static str, u32, u64)>();
    pin::<(u64, u64, &'static str)>();
    pin::<(&'static str, u64, u64)>();
    pin::<(u64, u64, &'static str, u8)>();
    pin::<(u64, u64, &'static str, u64)>();
    pin::<(&'static str, &'static str)>();
    pin::<(&'static str, &'static str, u8)>();
    pin::<(&'static str, String)>();
    pin::<(String, &'static str)>();
    pin::<(u64, u64, u64, &'static str)>();
    pin::<(u64, &'static str, u8)>();
    pin::<(Option<u64>, u64, u64, u8)>();
    pin::<(Option<u64>, &'static str, u8)>();
    pin::<R0>();
    pin::<N0>();
    pin::<C0>();
    pin::<K0>();
    pin::<(f64, u64)>();
    pin::<R1>();
    pin::<N1>();
    pin::<C1>();
    pin::<K1>();
    pin::<(f64, u64, f64)>();
    pin::<R2>();
    pin::<N2>();
    pin::<C2>();
    pin::<K2>();
    pin::<(u8,)>();
    pin::<R3>();
    pin::<N3>();
    pin::<C3>();
    pin::<K3>();
    pin::<(u8, u64)>();
    pin::<R4>();
    pin::<N4>();
    pin::<C4>();
    pin::<K4>();
    pin::<(u8, u64, u8)>();
    pin::<R5>();
    pin::<N5>();
    pin::<C5>();
    pin::<K5>();
    pin::<(u8, u64, u64, u64, u8)>();
    pin::<R6>();
    pin::<N6>();
    pin::<C6>();
    pin::<K6>();
    pin::<(u32,)>();
    pin::<R7>();
    pin::<N7>();
    pin::<C7>();
    pin::<K7>();
    pin::<(u32, u64)>();
    pin::<R8>();
    pin::<N8>();
    pin::<C8>();
    pin::<K8>();
    pin::<(u32, u64, u32, u32)>();
    pin::<R9>();
    pin::<N9>();
    pin::<C9>();
    pin::<K9>();
    pin::<(u64,)>();
    pin::<R10>();
    pin::<N10>();
    pin::<C10>();
    pin::<K10>();
    pin::<(u64, u32)>();
    pin::<R11>();
    pin::<N11>();
    pin::<C11>();
    pin::<K11>();
    pin::<(u64, u64)>();
    pin::<R12>();
    pin::<N12>();
    pin::<C12>();
    pin::<K12>();
    pin::<(u64, u64, u64)>();
    pin::<R13>();
    pin::<N13>();
    pin::<C13>();
    pin::<K13>();
    pin::<(u64, u64, u64, u64, u8)>();
    pin::<R14>();
    pin::<N14>();
    pin::<C14>();
    pin::<K14>();
    pin::<(u64, u64, u64, u64, u32)>();
    pin::<R15>();
    pin::<N15>();
    pin::<C15>();
    pin::<K15>();
    pin::<(u64, u64, u64, u64, u64)>();
    pin::<R16>();
    pin::<N16>();
    pin::<C16>();
    pin::<K16>();
    pin::<(u64, u64, u64, u64, u64, u64, u64, u64)>();
    pin::<R17>();
    pin::<N17>();
    pin::<C17>();
    pin::<K17>();
    pin::<(u64, u64, u64, u64, u64, u64, u64, u64, u16, u8)>();
    pin::<R18>();
    pin::<N18>();
    pin::<C18>();
    pin::<K18>();
    pin::<(u64, u64, u64, u64, u64, u64, u64, u64, u64)>();
    pin::<R19>();
    pin::<N19>();
    pin::<C19>();
    pin::<K19>();
    pin::<(f64,)>();
    pin::<R20>();
    pin::<N20>();
    pin::<C20>();
    pin::<K20>();
    pin::<R21>();
    pin::<N21>();
    pin::<C21>();
    pin::<K21>();
    pin::<R22>();
    pin::<N22>();
    pin::<C22>();
    pin::<K22>();
    pin::<R23>();
    pin::<N23>();
    pin::<C23>();
    pin::<K23>();
    pin::<R24>();
    pin::<N24>();
    pin::<C24>();
    pin::<K24>();
    pin::<R25>();
    pin::<N25>();
    pin::<C25>();
    pin::<K25>();
    pin::<(u64, u64, u64, u32)>();
    pin::<R26>();
    pin::<N26>();
    pin::<C26>();
    pin::<K26>();
    pin::<(u64, u64, u64, u64, u64, u64)>();
    pin::<R27>();
    pin::<N27>();
    pin::<C27>();
    pin::<K27>();
    pin::<(u64, u64, u64, u64, u64, u64, u64, u64, u64, f64)>();
    pin::<R28>();
    pin::<N28>();
    pin::<C28>();
    pin::<K28>();
    pin::<(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64)>();
    pin::<R29>();
    pin::<N29>();
    pin::<C29>();
    pin::<K29>();
    pin::<(f64, u64, u64, f64)>();
    pin::<R30>();
    pin::<N30>();
    pin::<C30>();
    pin::<K30>();
    pin::<R31>();
    pin::<N31>();
    pin::<C31>();
    pin::<K31>();
    pin::<(u64, u8, u64, u8)>();
    pin::<R32>();
    pin::<N32>();
    pin::<C32>();
    pin::<K32>();
    pin::<(u64, u32, u64, u32)>();
    pin::<R33>();
    pin::<N33>();
    pin::<C33>();
    pin::<K33>();
    pin::<R34>();
    pin::<N34>();
    pin::<C34>();
    pin::<K34>();
    pin::<(u64, u64, u8, u64, u64)>();
    pin::<R35>();
    pin::<N35>();
    pin::<C35>();
    pin::<K35>();
    pin::<(u64, u64, u8, u64, u64, f64, u64, u16, u8, u64, u64, u64, u32)>();
    pin::<R36>();
    pin::<N36>();
    pin::<C36>();
    pin::<K36>();
    pin::<R37>();
    pin::<N37>();
    pin::<C37>();
    pin::<K37>();
    pin::<(u64, u64, u64, u64)>();
    pin::<R38>();
    pin::<N38>();
    pin::<C38>();
    pin::<K38>();
    pin::<R39>();
    pin::<N39>();
    pin::<C39>();
    pin::<K39>();
    pin::<(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64)>();
    pin::<R40>();
    pin::<N40>();
    pin::<C40>();
    pin::<K40>();
    pin::<(u8, u64, u64, u64, u64, f64, u16, u8)>();
    pin::<R41>();
    pin::<N41>();
    pin::<C41>();
    pin::<K41>();
    pin::<(u8, u64, u64, u64, u64, u64, u16, u8)>();
    pin::<R42>();
    pin::<N42>();
    pin::<C42>();
    pin::<K42>();
    pin::<(u64, u32, u64, f64, u64, u64, u32)>();
    pin::<R43>();
    pin::<N43>();
    pin::<C43>();
    pin::<K43>();
    pin::<(u64, u64, u64, f64, u64, u64, u32)>();
    pin::<R44>();
    pin::<N44>();
    pin::<C44>();
    pin::<K44>();
    pin::<(u64, u64, u64, u8, u64, u64, u8)>();
    pin::<R45>();
    pin::<N45>();
    pin::<C45>();
    pin::<K45>();
    pin::<(u64, u64, u64, u64, u64, f64, u16, u8)>();
    pin::<R46>();
    pin::<N46>();
    pin::<C46>();
    pin::<K46>();
    pin::<R47>();
    pin::<N47>();
    pin::<C47>();
    pin::<K47>();
    pin::<(u64, u64, u64, u64, u64, u64, u8)>();
    pin::<R48>();
    pin::<N48>();
    pin::<C48>();
    pin::<K48>();
    pin::<(u64, u64, u64, u64, u64, u64, u64)>();
    pin::<R49>();
    pin::<N49>();
    pin::<C49>();
    pin::<K49>();
    pin::<(u64, u64, u32, u64, u64, u64, u64, u64)>();
    pin::<R50>();
    pin::<N50>();
    pin::<C50>();
    pin::<K50>();
    pin::<R51>();
    pin::<N51>();
    pin::<C51>();
    pin::<K51>();
    pin::<R52>();
    pin::<N52>();
    pin::<C52>();
    pin::<K52>();
    pin::<R53>();
    pin::<N53>();
    pin::<C53>();
    pin::<K53>();
    pin::<(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64)>();
    pin::<R54>();
    pin::<N54>();
    pin::<C54>();
    pin::<K54>();
    pin::<(u64, u64, u64, u64, u64, u64, u64, u32)>();
    pin::<R55>();
    pin::<N55>();
    pin::<C55>();
    pin::<K55>();
    pin::<(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u32)>();
    pin::<R56>();
    pin::<N56>();
    pin::<C56>();
    pin::<K56>();
    pin::<(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u32)>();
    pin::<[u64; 1]>();
    pin::<[u64; 2]>();
    pin::<[u64; 4]>();
    pin::<[u64; 7]>();
    pin::<[u64; 8]>();
    pin::<[u64; 13]>();
    pin::<[u64; 14]>();
    pin::<[u64; 15]>();
    pin::<[u64; 16]>();
    pin::<[u64; 19]>();
    pin::<[u64; 21]>();
    pin::<[u64; 23]>();
    pin::<[u64; 28]>();
    pin::<[u64; 32]>();
    pin::<String>();
    pin::<Z0>();
    pin::<Z1>();
    pin::<Z2>();
    pin::<Z3>();
    pin::<Z4>();
    pin::<Z5>();
    pin::<Z6>();
    pin::<Z7>();
    pin::<Z8>();
    pin::<Z9>();
    pin::<Z10>();
    pin::<Z11>();
    pin::<Z12>();
    pin::<Z13>();
    pin::<Z14>();
    pin::<Z15>();
    pin::<Z16>();
    pin::<Z17>();
    pin::<Z18>();
    pin::<Z19>();
    pin::<Z20>();
    pin::<Z21>();
    pin::<Z22>();
    pin::<Z23>();
    pin::<Z24>();
    pin::<Z25>();
    pin::<Z26>();
    pin::<Z27>();
    pin::<Z28>();
    pin::<Z29>();
    pin::<Z30>();
    pin::<Z31>();
    pin::<Z32>();
    pin::<Z33>();
    pin::<Z34>();
    pin::<Z35>();
    pin::<Z36>();
    pin::<Z37>();
    pin::<Z38>();
    pin::<Z39>();
    pin::<Z40>();
    pin::<Z41>();
    pin::<Z42>();
    pin::<Z43>();
    pin::<Z44>();
    pin::<Z45>();
    pin::<Z46>();
    pin::<Z47>();
    pin::<Z48>();
    pin::<Z49>();
    pin::<Z50>();
    pin::<Z51>();
    pin::<Z52>();
    pin::<Z53>();
    pin::<Z54>();
    pin::<Z55>();
    pin::<Z56>();
    pin::<Z57>();
    pin::<Z58>();
    pin::<Z59>();
    pin::<Z60>();
    pin::<Z61>();
    pin::<Z62>();
    pin::<Z63>();
    pin::<Z64>();
    pin::<Z65>();
    pin::<Z66>();
    pin::<Z67>();
    pin::<Z68>();
    pin::<Z69>();
    pin::<Z70>();
    pin::<Z71>();
    pin::<Z72>();
    pin::<Z73>();
    pin::<Z74>();
    pin::<Z75>();
    pin::<Z76>();
    pin::<Z77>();
    pin::<Z78>();
    pin::<Z79>();
    pin::<Z80>();
    pin::<Z81>();
    pin::<Z82>();
    pin::<Z83>();
    pin::<Z84>();
    pin::<Z85>();
    pin::<Z86>();
    pin::<Z87>();
    pin::<Z88>();
    pin::<Z89>();
    pin::<Z90>();
    pin::<Z91>();
    pin::<Z92>();
    pin::<Z93>();
    pin::<Z94>();
    pin::<Z95>();
    pin::<Z96>();
    pin::<Z97>();
    pin::<Z98>();
    pin::<Z99>();
    pin::<Z100>();
    pin::<Z101>();
    pin::<Z102>();
    pin::<Z103>();
    pin::<Z104>();
    pin::<Z105>();
    pin::<Z106>();
    pin::<Z107>();
    pin::<Z108>();
    pin::<Z109>();
    pin::<Z110>();
    pin::<Z111>();
    pin::<Z112>();
    pin::<Z113>();
    pin::<Z114>();
    pin::<Z115>();
    pin::<Z116>();
    pin::<Z117>();
    pin::<Z118>();
    pin::<Z119>();
    pin::<Z120>();
    pin::<Z121>();
    pin::<Z122>();
    pin::<Z123>();
    pin::<Z124>();
    pin::<Z125>();
    pin::<Z126>();
    pin::<Z127>();
    pin::<Z128>();
    pin::<Z129>();
    pin::<Z130>();
    pin::<Z131>();
    pin::<Z132>();
    pin::<Z133>();
    pin::<Z134>();
    pin::<Z135>();
    pin::<Z136>();
    pin::<Z137>();
    pin::<Z138>();
    pin::<Z139>();
    pin::<Z140>();
    pin::<Z141>();
    pin::<Z142>();
    pin::<Z143>();
    pin::<Z144>();
    pin::<Z145>();
    pin::<Z146>();
    pin::<Z147>();
    pin::<Z148>();
    pin::<Z149>();
    pin::<Z150>();
    pin::<Z151>();
    pin::<Z152>();
    pin::<Z153>();
    pin::<Z154>();
    pin::<Z155>();
    pin::<Z156>();
    pin::<Z157>();
    pin::<Z158>();
    pin::<Z159>();
    pin::<Z160>();
    pin::<Z161>();
    pin::<Z162>();
    pin::<Z163>();
    pin::<Z164>();
    pin::<Z165>();
    pin::<Z166>();
    pin::<Z167>();
    pin::<Z168>();
    pin::<Z169>();
    pin::<Z170>();
    pin::<Z171>();
    pin::<Z172>();
    pin::<Z173>();
    pin::<Z174>();
    pin::<Z175>();
    pin::<Z176>();
    pin::<Z177>();
    pin::<Z178>();
    pin::<(u32, u32, u64)>();
    pin::<(u16, u64)>();
    pin::<(u64, u8)>();
    pin::<(bool, u64)>();
    pin::<(u64, bool)>();
    pin::<(u32, f64)>();
    pin::<(f64, u32)>();
    pin::<(u64, f64)>();
    pin::<(u32, u32)>();
    n
}

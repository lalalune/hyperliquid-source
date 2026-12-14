#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
//! `<VecDeque<T> as Clone>::clone` as the only user of each element type, so the with_capacity +
//! SpecExtend<Cloned<vec_deque::Iter>> path has a single caller and is inlined into clone
//! (inlining context). Element types: generated std tuples and the rsc_d_dq layout stand-ins.
use std::collections::VecDeque;
use std::hint::black_box as bb;
/// Pure layout stand-ins: plain structs with derived Clone/Copy only, no hand-written impls.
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
}
use standin::*;
pub fn pin<T: Clone + 'static>() {
    bb(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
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
    n
}

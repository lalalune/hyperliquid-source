//! Vec<Row>::into_iter().take(n).collect() for node #115 0x2eea5d0 (in-place from_iter). Row is a layout model
//! (88 bytes: a 32-byte enum of Vec<[u64; 4]> or BTreeMap<u64, [u64; 3]>, then 56 bytes of plain words), not the #115 type.
use std::hint::black_box;
use std::collections::BTreeMap;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub mod rows {
    use std::collections::BTreeMap;
    pub enum E { A(Vec<[u64; 4]>), B(BTreeMap<u64, [u64; 3]>) }
    pub struct Row { pub e: E, pub rest: [u64; 7] }
    const _: () = assert!(size_of::<Row>() == 88);
}

pub mod a {
    use super::rows::Row;
    #[inline(never)]
    pub fn take_rows(v: Vec<Row>, n: usize) -> Vec<Row> { v.into_iter().take(n).collect() }
}

pub mod b {
    use super::rows::Row;
    use std::collections::BTreeMap;
    #[inline(never)]
    pub fn take_rows2(v: Vec<Row>, n: usize) -> Vec<Row> { v.into_iter().take(n + 1).collect() }
    // A second consumer of the map keeps BTreeMap drop inlined into the row drop, as in #115 (shared findings).
    #[inline(never)]
    pub fn map_rows(m: BTreeMap<u64, [u64; 3]>) -> Vec<(u64, [u64; 3])> { m.into_iter().collect() }
}

fn main() {
    black_box(fil0::f0(black_box(1)));
    black_box(fil0::f1(black_box(1)));
    black_box(fil1::f0(black_box(1)));
    black_box(fil1::f1(black_box(1)));
    let n: usize = black_box(3);
    black_box(b::map_rows(black_box(BTreeMap::new())));
    black_box(a::take_rows(black_box(Vec::new()), n));
    black_box(b::take_rows2(black_box(Vec::new()), n));
}
// fil0 and fil1 are code of no meaning: they only move the codegen-unit borders (a build device, not #115 code).
pub mod fil0 {
    #[inline(never)] pub fn f0(x: u64) -> u64 { let mut a = x; a = a.rotate_left(1) ^ 0; a = a.rotate_left(2) ^ 7; a = a.rotate_left(3) ^ 14; a = a.rotate_left(4) ^ 21; a = a.rotate_left(5) ^ 28; a = a.rotate_left(6) ^ 35; a = a.rotate_left(7) ^ 42; a = a.rotate_left(8) ^ 49; a = a.rotate_left(9) ^ 56; a = a.rotate_left(10) ^ 63; a = a.rotate_left(11) ^ 70; a = a.rotate_left(12) ^ 77; a = a.rotate_left(13) ^ 84; a = a.rotate_left(14) ^ 91; a = a.rotate_left(15) ^ 98; a = a.rotate_left(16) ^ 105; a = a.rotate_left(17) ^ 112; a = a.rotate_left(18) ^ 119; a = a.rotate_left(19) ^ 126; a = a.rotate_left(20) ^ 133; a }
    #[inline(never)] pub fn f1(x: u64) -> u64 { let mut a = x; a = a.rotate_left(1) ^ 1; a = a.rotate_left(2) ^ 8; a = a.rotate_left(3) ^ 15; a = a.rotate_left(4) ^ 22; a = a.rotate_left(5) ^ 29; a = a.rotate_left(6) ^ 36; a = a.rotate_left(7) ^ 43; a = a.rotate_left(8) ^ 50; a = a.rotate_left(9) ^ 57; a = a.rotate_left(10) ^ 64; a = a.rotate_left(11) ^ 71; a = a.rotate_left(12) ^ 78; a = a.rotate_left(13) ^ 85; a = a.rotate_left(14) ^ 92; a = a.rotate_left(15) ^ 99; a = a.rotate_left(16) ^ 106; a = a.rotate_left(17) ^ 113; a = a.rotate_left(18) ^ 120; a = a.rotate_left(19) ^ 127; a = a.rotate_left(20) ^ 134; a }
}
pub mod fil1 {
    #[inline(never)] pub fn f0(x: u64) -> u64 { let mut a = x; a = a.rotate_left(1) ^ 0; a = a.rotate_left(2) ^ 7; a = a.rotate_left(3) ^ 14; a = a.rotate_left(4) ^ 21; a = a.rotate_left(5) ^ 28; a = a.rotate_left(6) ^ 35; a = a.rotate_left(7) ^ 42; a = a.rotate_left(8) ^ 49; a = a.rotate_left(9) ^ 56; a = a.rotate_left(10) ^ 63; a = a.rotate_left(11) ^ 70; a = a.rotate_left(12) ^ 77; a = a.rotate_left(13) ^ 84; a = a.rotate_left(14) ^ 91; a = a.rotate_left(15) ^ 98; a = a.rotate_left(16) ^ 105; a = a.rotate_left(17) ^ 112; a = a.rotate_left(18) ^ 119; a = a.rotate_left(19) ^ 126; a = a.rotate_left(20) ^ 133; a = a.rotate_left(21) ^ 140; a = a.rotate_left(22) ^ 147; a = a.rotate_left(23) ^ 154; a = a.rotate_left(24) ^ 161; a = a.rotate_left(25) ^ 168; a = a.rotate_left(26) ^ 175; a = a.rotate_left(27) ^ 182; a = a.rotate_left(28) ^ 189; a = a.rotate_left(29) ^ 196; a = a.rotate_left(30) ^ 203; a = a.rotate_left(31) ^ 210; a = a.rotate_left(32) ^ 217; a = a.rotate_left(33) ^ 224; a = a.rotate_left(34) ^ 231; a = a.rotate_left(35) ^ 238; a = a.rotate_left(36) ^ 245; a = a.rotate_left(37) ^ 252; a = a.rotate_left(38) ^ 259; a = a.rotate_left(39) ^ 266; a = a.rotate_left(40) ^ 273; a = a.rotate_left(41) ^ 280; a = a.rotate_left(42) ^ 287; a = a.rotate_left(43) ^ 294; a = a.rotate_left(44) ^ 301; a = a.rotate_left(45) ^ 308; a = a.rotate_left(46) ^ 315; a = a.rotate_left(47) ^ 322; a = a.rotate_left(48) ^ 329; a = a.rotate_left(49) ^ 336; a = a.rotate_left(50) ^ 343; a = a.rotate_left(51) ^ 350; a = a.rotate_left(52) ^ 357; a = a.rotate_left(53) ^ 364; a = a.rotate_left(54) ^ 371; a = a.rotate_left(55) ^ 378; a = a.rotate_left(56) ^ 385; a = a.rotate_left(57) ^ 392; a = a.rotate_left(58) ^ 399; a = a.rotate_left(59) ^ 406; a = a.rotate_left(60) ^ 413; a }
    #[inline(never)] pub fn f1(x: u64) -> u64 { let mut a = x; a = a.rotate_left(1) ^ 1; a = a.rotate_left(2) ^ 8; a = a.rotate_left(3) ^ 15; a = a.rotate_left(4) ^ 22; a = a.rotate_left(5) ^ 29; a = a.rotate_left(6) ^ 36; a = a.rotate_left(7) ^ 43; a = a.rotate_left(8) ^ 50; a = a.rotate_left(9) ^ 57; a = a.rotate_left(10) ^ 64; a = a.rotate_left(11) ^ 71; a = a.rotate_left(12) ^ 78; a = a.rotate_left(13) ^ 85; a = a.rotate_left(14) ^ 92; a = a.rotate_left(15) ^ 99; a = a.rotate_left(16) ^ 106; a = a.rotate_left(17) ^ 113; a = a.rotate_left(18) ^ 120; a = a.rotate_left(19) ^ 127; a = a.rotate_left(20) ^ 134; a = a.rotate_left(21) ^ 141; a = a.rotate_left(22) ^ 148; a = a.rotate_left(23) ^ 155; a = a.rotate_left(24) ^ 162; a = a.rotate_left(25) ^ 169; a = a.rotate_left(26) ^ 176; a = a.rotate_left(27) ^ 183; a = a.rotate_left(28) ^ 190; a = a.rotate_left(29) ^ 197; a = a.rotate_left(30) ^ 204; a = a.rotate_left(31) ^ 211; a = a.rotate_left(32) ^ 218; a = a.rotate_left(33) ^ 225; a = a.rotate_left(34) ^ 232; a = a.rotate_left(35) ^ 239; a = a.rotate_left(36) ^ 246; a = a.rotate_left(37) ^ 253; a = a.rotate_left(38) ^ 260; a = a.rotate_left(39) ^ 267; a = a.rotate_left(40) ^ 274; a = a.rotate_left(41) ^ 281; a = a.rotate_left(42) ^ 288; a = a.rotate_left(43) ^ 295; a = a.rotate_left(44) ^ 302; a = a.rotate_left(45) ^ 309; a = a.rotate_left(46) ^ 316; a = a.rotate_left(47) ^ 323; a = a.rotate_left(48) ^ 330; a = a.rotate_left(49) ^ 337; a = a.rotate_left(50) ^ 344; a = a.rotate_left(51) ^ 351; a = a.rotate_left(52) ^ 358; a = a.rotate_left(53) ^ 365; a = a.rotate_left(54) ^ 372; a = a.rotate_left(55) ^ 379; a = a.rotate_left(56) ^ 386; a = a.rotate_left(57) ^ 393; a = a.rotate_left(58) ^ 400; a = a.rotate_left(59) ^ 407; a = a.rotate_left(60) ^ 414; a }
}

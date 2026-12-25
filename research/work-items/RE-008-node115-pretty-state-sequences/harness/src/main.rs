//! serde_json `PrettyFormatter` writers of the node's sequences and margin tables (MIT). The crate has only value types and roots:
//! every writer is published generic code.
#![allow(dead_code)]
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use serde_json::ser::{CompactFormatter, Compound, PrettyFormatter};
use std::collections::VecDeque;

mod filler;
mod records;
mod tables;
use records::*;
use tables::*;

type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
type Compact<'a> = serde_json::Serializer<&'a mut Vec<u8>, CompactFormatter>;
type P<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
type C<'a> = Compound<'a, &'a mut Vec<u8>, CompactFormatter>;

/// Keep one address per generic instance: the writer stays a separate function whatever its callers do.
struct Keep(#[allow(dead_code)] *const ());
unsafe impl Sync for Keep {}
macro_rules! keep { ($($n:ident = $e:expr;)*) => { $( #[used] static $n: Keep = Keep($e as *const ()); )* } }
macro_rules! wide { ($($n:ident $k:literal;)*) => { $( keep! { $n = <Wide<$k> as Serialize>::serialize::<&'static mut Pretty<'static>>; } )* } }
keep! {
    R0 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, OraclePxs)>>;
    R1 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, W<8>)>>;
    R2 = <OraclePxs as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R3 = <InnerTime as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R4 = <P<'static> as SerializeSeq>::serialize_element::<InnerTime>;
    R5 = <P<'static> as SerializeMap>::serialize_entry::<str, InnerTime>;
    R6 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<W<24>>>;
    R7 = <P<'static> as SerializeMap>::serialize_entry::<str, Queue<W<4>>>;
    R8 = <P<'static> as SerializeMap>::serialize_entry::<str, W<8>>;
    R9 = <P<'static> as SerializeMap>::serialize_entry::<str, OraclePxs>;
    R10 = <RawMarginTable as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R11 = <&'static mut Pretty<'static> as Serializer>::collect_seq::<&'static Vec<MarginTier>>;
    R12 = <&'static mut Pretty<'static> as Serializer>::collect_seq::<&'static Ring<N64>>;
    R13 = <P<'static> as SerializeMap>::serialize_entry::<str, Half>;
    R14 = <Digest as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R15 = <Addr as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R16 = <M64 as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R17 = <M64 as Serialize>::serialize::<&'static mut Compact<'static>>;
    R18 = <N64 as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R19 = <N64 as Serialize>::serialize::<&'static mut Compact<'static>>;
    R20 = <P<'static> as SerializeMap>::serialize_entry::<str, u64>;
    R21 = <C<'static> as SerializeMap>::serialize_entry::<str, u64>;
    R22 = <P<'static> as SerializeSeq>::serialize_element::<u64>;
    R23 = <C<'static> as SerializeSeq>::serialize_element::<u64>;
}
wide! {
    Q1 1; Q2 2; Q3 3; Q4 4; Q5 5; Q6 6; Q7 7; Q8 8; Q9 9; Q10 10;
    Q11 11; Q12 12; Q13 13; Q14 14; Q15 15; Q16 16; Q17 17; Q18 18; Q19 19; Q20 20;
    Q21 21; Q22 22; Q23 23; Q24 24; Q25 25; Q26 26; Q27 27; Q28 28; Q29 29; Q30 30;
}
fn main() {
    std::hint::black_box([
        &R0, &R1, &R2, &R3, &R4, &R5, &R6, &R7, &R8, &R9, &R10, &R11, &R12, &R13, &R14, &R15,
        &R16, &R17, &R18, &R19, &R20, &R21, &R22, &R23, &Q1, &Q2, &Q3, &Q4, &Q5, &Q6, &Q7, &Q8,
        &Q9, &Q10, &Q11, &Q12, &Q13, &Q14, &Q15, &Q16, &Q17, &Q18, &Q19, &Q20, &Q21, &Q22, &Q23, &Q24,
        &Q25, &Q26, &Q27, &Q28, &Q29, &Q30,
    ]);
    filler::all(std::env::args().count());
}

//! MIT, RE-028 #3924. Node #115 direct batch handler collector (0x231cae0). Source from
//! RE-010-node115-batch-and-link-handlers (batch.rs, types.rs, direct copy). Changed here: the
//! jemalloc ABI shim, codegen-unit fillers and main. Batch handler: clone the rows, refuse more
//! than 10,000, run each row.
#![allow(dead_code)]
macro_rules! unit {
    ($n:ident) => {
        #[inline(never)]
        pub fn $n(x: &mut [u64; 8]) {
            x[0] = std::hint::black_box(x[0]).wrapping_mul(3); x[1] = std::hint::black_box(x[3]).wrapping_mul(4); x[2] = std::hint::black_box(x[6]).wrapping_mul(5); x[3] = std::hint::black_box(x[1]).wrapping_mul(6); x[4] = std::hint::black_box(x[4]).wrapping_mul(7); x[5] = std::hint::black_box(x[7]).wrapping_mul(8); x[6] = std::hint::black_box(x[2]).wrapping_mul(9); x[7] = std::hint::black_box(x[5]).wrapping_mul(10); x[0] = std::hint::black_box(x[0]).wrapping_mul(11); x[1] = std::hint::black_box(x[3]).wrapping_mul(12); x[2] = std::hint::black_box(x[6]).wrapping_mul(13); x[3] = std::hint::black_box(x[1]).wrapping_mul(14); x[4] = std::hint::black_box(x[4]).wrapping_mul(15); x[5] = std::hint::black_box(x[7]).wrapping_mul(16); x[6] = std::hint::black_box(x[2]).wrapping_mul(17); x[7] = std::hint::black_box(x[5]).wrapping_mul(18); x[0] = std::hint::black_box(x[0]).wrapping_mul(19); x[1] = std::hint::black_box(x[3]).wrapping_mul(20); x[2] = std::hint::black_box(x[6]).wrapping_mul(21); x[3] = std::hint::black_box(x[1]).wrapping_mul(22); x[4] = std::hint::black_box(x[4]).wrapping_mul(23); x[5] = std::hint::black_box(x[7]).wrapping_mul(24); x[6] = std::hint::black_box(x[2]).wrapping_mul(25); x[7] = std::hint::black_box(x[5]).wrapping_mul(26); x[0] = std::hint::black_box(x[0]).wrapping_mul(27); x[1] = std::hint::black_box(x[3]).wrapping_mul(28); x[2] = std::hint::black_box(x[6]).wrapping_mul(29); x[3] = std::hint::black_box(x[1]).wrapping_mul(30); x[4] = std::hint::black_box(x[4]).wrapping_mul(31); x[5] = std::hint::black_box(x[7]).wrapping_mul(32); x[6] = std::hint::black_box(x[2]).wrapping_mul(33); x[7] = std::hint::black_box(x[5]).wrapping_mul(34); x[0] = std::hint::black_box(x[0]).wrapping_mul(35); x[1] = std::hint::black_box(x[3]).wrapping_mul(36); x[2] = std::hint::black_box(x[6]).wrapping_mul(37); x[3] = std::hint::black_box(x[1]).wrapping_mul(38); x[4] = std::hint::black_box(x[4]).wrapping_mul(39); x[5] = std::hint::black_box(x[7]).wrapping_mul(40); x[6] = std::hint::black_box(x[2]).wrapping_mul(41); x[7] = std::hint::black_box(x[5]).wrapping_mul(42); x[0] = std::hint::black_box(x[0]).wrapping_mul(43); x[1] = std::hint::black_box(x[3]).wrapping_mul(44); x[2] = std::hint::black_box(x[6]).wrapping_mul(45); x[3] = std::hint::black_box(x[1]).wrapping_mul(46); x[4] = std::hint::black_box(x[4]).wrapping_mul(47); x[5] = std::hint::black_box(x[7]).wrapping_mul(48); x[6] = std::hint::black_box(x[2]).wrapping_mul(49); x[7] = std::hint::black_box(x[5]).wrapping_mul(50); x[0] = std::hint::black_box(x[0]).wrapping_mul(51); x[1] = std::hint::black_box(x[3]).wrapping_mul(52); x[2] = std::hint::black_box(x[6]).wrapping_mul(53); x[3] = std::hint::black_box(x[1]).wrapping_mul(54); x[4] = std::hint::black_box(x[4]).wrapping_mul(55); x[5] = std::hint::black_box(x[7]).wrapping_mul(56); x[6] = std::hint::black_box(x[2]).wrapping_mul(57); x[7] = std::hint::black_box(x[5]).wrapping_mul(58); x[0] = std::hint::black_box(x[0]).wrapping_mul(59); x[1] = std::hint::black_box(x[3]).wrapping_mul(60); x[2] = std::hint::black_box(x[6]).wrapping_mul(61); x[3] = std::hint::black_box(x[1]).wrapping_mul(62); x[4] = std::hint::black_box(x[4]).wrapping_mul(63); x[5] = std::hint::black_box(x[7]).wrapping_mul(64); x[6] = std::hint::black_box(x[2]).wrapping_mul(65); x[7] = std::hint::black_box(x[5]).wrapping_mul(66); x[0] = std::hint::black_box(x[0]).wrapping_mul(67); x[1] = std::hint::black_box(x[3]).wrapping_mul(68); x[2] = std::hint::black_box(x[6]).wrapping_mul(69); x[3] = std::hint::black_box(x[1]).wrapping_mul(70); x[4] = std::hint::black_box(x[4]).wrapping_mul(71); x[5] = std::hint::black_box(x[7]).wrapping_mul(72); x[6] = std::hint::black_box(x[2]).wrapping_mul(73); x[7] = std::hint::black_box(x[5]).wrapping_mul(74); x[0] = std::hint::black_box(x[0]).wrapping_mul(75); x[1] = std::hint::black_box(x[3]).wrapping_mul(76); x[2] = std::hint::black_box(x[6]).wrapping_mul(77); x[3] = std::hint::black_box(x[1]).wrapping_mul(78); x[4] = std::hint::black_box(x[4]).wrapping_mul(79); x[5] = std::hint::black_box(x[7]).wrapping_mul(80); x[6] = std::hint::black_box(x[2]).wrapping_mul(81); x[7] = std::hint::black_box(x[5]).wrapping_mul(82); x[0] = std::hint::black_box(x[0]).wrapping_mul(83); x[1] = std::hint::black_box(x[3]).wrapping_mul(84); x[2] = std::hint::black_box(x[6]).wrapping_mul(85); x[3] = std::hint::black_box(x[1]).wrapping_mul(86); x[4] = std::hint::black_box(x[4]).wrapping_mul(87); x[5] = std::hint::black_box(x[7]).wrapping_mul(88); x[6] = std::hint::black_box(x[2]).wrapping_mul(89); x[7] = std::hint::black_box(x[5]).wrapping_mul(90); x[0] = std::hint::black_box(x[0]).wrapping_mul(91); x[1] = std::hint::black_box(x[3]).wrapping_mul(92); x[2] = std::hint::black_box(x[6]).wrapping_mul(93); x[3] = std::hint::black_box(x[1]).wrapping_mul(94); x[4] = std::hint::black_box(x[4]).wrapping_mul(95); x[5] = std::hint::black_box(x[7]).wrapping_mul(96); x[6] = std::hint::black_box(x[2]).wrapping_mul(97); x[7] = std::hint::black_box(x[5]).wrapping_mul(98); x[0] = std::hint::black_box(x[0]).wrapping_mul(99); x[1] = std::hint::black_box(x[3]).wrapping_mul(100); x[2] = std::hint::black_box(x[6]).wrapping_mul(101); x[3] = std::hint::black_box(x[1]).wrapping_mul(102); x[4] = std::hint::black_box(x[4]).wrapping_mul(103); x[5] = std::hint::black_box(x[7]).wrapping_mul(104); x[6] = std::hint::black_box(x[2]).wrapping_mul(105); x[7] = std::hint::black_box(x[5]).wrapping_mul(106); x[0] = std::hint::black_box(x[0]).wrapping_mul(107); x[1] = std::hint::black_box(x[3]).wrapping_mul(108); x[2] = std::hint::black_box(x[6]).wrapping_mul(109); x[3] = std::hint::black_box(x[1]).wrapping_mul(110); x[4] = std::hint::black_box(x[4]).wrapping_mul(111); x[5] = std::hint::black_box(x[7]).wrapping_mul(112); x[6] = std::hint::black_box(x[2]).wrapping_mul(113); x[7] = std::hint::black_box(x[5]).wrapping_mul(114); x[0] = std::hint::black_box(x[0]).wrapping_mul(115); x[1] = std::hint::black_box(x[3]).wrapping_mul(116); x[2] = std::hint::black_box(x[6]).wrapping_mul(117); x[3] = std::hint::black_box(x[1]).wrapping_mul(118); x[4] = std::hint::black_box(x[4]).wrapping_mul(119); x[5] = std::hint::black_box(x[7]).wrapping_mul(120); x[6] = std::hint::black_box(x[2]).wrapping_mul(121); x[7] = std::hint::black_box(x[5]).wrapping_mul(122); x[0] = std::hint::black_box(x[0]).wrapping_mul(123); x[1] = std::hint::black_box(x[3]).wrapping_mul(124); x[2] = std::hint::black_box(x[6]).wrapping_mul(125); x[3] = std::hint::black_box(x[1]).wrapping_mul(126); x[4] = std::hint::black_box(x[4]).wrapping_mul(127); x[5] = std::hint::black_box(x[7]).wrapping_mul(128); x[6] = std::hint::black_box(x[2]).wrapping_mul(129); x[7] = std::hint::black_box(x[5]).wrapping_mul(130); x[0] = std::hint::black_box(x[0]).wrapping_mul(131); x[1] = std::hint::black_box(x[3]).wrapping_mul(132); x[2] = std::hint::black_box(x[6]).wrapping_mul(133); x[3] = std::hint::black_box(x[1]).wrapping_mul(134); x[4] = std::hint::black_box(x[4]).wrapping_mul(135); x[5] = std::hint::black_box(x[7]).wrapping_mul(136); x[6] = std::hint::black_box(x[2]).wrapping_mul(137); x[7] = std::hint::black_box(x[5]).wrapping_mul(138); x[0] = std::hint::black_box(x[0]).wrapping_mul(139); x[1] = std::hint::black_box(x[3]).wrapping_mul(140); x[2] = std::hint::black_box(x[6]).wrapping_mul(141); x[3] = std::hint::black_box(x[1]).wrapping_mul(142); x[4] = std::hint::black_box(x[4]).wrapping_mul(143); x[5] = std::hint::black_box(x[7]).wrapping_mul(144); x[6] = std::hint::black_box(x[2]).wrapping_mul(145); x[7] = std::hint::black_box(x[5]).wrapping_mul(146); x[0] = std::hint::black_box(x[0]).wrapping_mul(147); x[1] = std::hint::black_box(x[3]).wrapping_mul(148); x[2] = std::hint::black_box(x[6]).wrapping_mul(149); x[3] = std::hint::black_box(x[1]).wrapping_mul(150); x[4] = std::hint::black_box(x[4]).wrapping_mul(151); x[5] = std::hint::black_box(x[7]).wrapping_mul(152);
        }
    };
}
use std::hint::black_box as b;
use std::collections::BTreeMap;

pub type User = [u8; 20];
pub type Check = Result<(), Error>;
pub type Reply = Result<Resp, Error>;

/// 112 bytes. The owned variants keep the drop glue a call.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    TooMany = 0x158,
    Linked(String) = 0x16f,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Rows(Vec<Check>) = 0,
    Wide([u128; 7]) = 1,
    Done = 0xe,
}


#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

pub struct State([u64; 64]);
#[derive(Clone)]
#[repr(C)]
pub struct Head([u64; 3]);
#[derive(Clone)]
#[repr(C)]
pub struct Body([u64; 7]);
#[derive(Clone)]
#[repr(C)]
pub struct Row { head: Head, body: Body }
#[repr(C)]
pub struct Batch { rows: Vec<Row>, flag: u8 }

unit!(fill);

/// Stand-in for the row handler, which is outside this comparison. It may unwind.
#[inline(never)]
pub fn row(s: &mut State, u: User, head: Head, body: Body, flag: u8) -> Check {
    if b(false) {
        panic!();
    }
    b((s, &u, &head, &body, flag));
    b(Ok(()))
}

mod copying {
    use super::*;
    unit!(fill);
    pub fn copy(v: &Vec<Row>) -> Vec<Row> { v[..v.len()].to_vec() }
}
mod limits {
    use super::*;
    unit!(fill);
    pub trait Count { fn count(&self) -> usize; }
    impl<T> Count for Vec<T> {
        #[inline]
        fn count(&self) -> usize { self.len() }
    }
    /// Gives the rows back. Refused rows leave their three words in the error's unused bytes.
    pub fn within<T: Count>(rows: T) -> Result<T, Error> {
        if rows.count() > 10_000 {
            return Err(Error::TooMany);
        }
        Ok(rows)
    }
}
mod consume {
    use super::*;
    unit!(fill);
    pub fn run(s: &mut State, u: &User, rows: Vec<Row>, flag: u8) -> Vec<Check> {
        rows.into_iter().map(|Row { head, body }| row(s, *u, head, body, flag)).collect()
    }
}

pub fn batch(v: &Batch, u: &User, s: &mut State) -> Reply {
    let rows = limits::within(copying::copy(&v.rows))?;
    let results = consume::run(s, u, rows, v.flag);
    Ok(Resp::Rows(results))
}

mod extra {
    unit!(fill);
    #[inline(never)]
    pub fn fold_u8(v: Vec<u8>) -> u8 {
        v.into_iter().fold(0, |a, b| a ^ b)
    }
    #[inline(never)]
    pub fn fold_u16(v: Vec<u16>) -> u16 {
        v.into_iter().fold(0, |a, b| a ^ b)
    }
    #[inline(never)]
    pub fn fold_u32(v: Vec<u32>) -> u32 {
        v.into_iter().fold(0, |a, b| a ^ b)
    }
    #[inline(never)]
    pub fn fold_u64(v: Vec<u64>) -> u64 {
        v.into_iter().fold(0, |a, b| a ^ b)
    }
    #[inline(never)]
    pub fn fold_i8(v: Vec<i8>) -> i8 {
        v.into_iter().fold(0, |a, b| a ^ b)
    }
}

fn main() {
    let mut x = b([1u64; 8]);
    fill(&mut x);
    copying::fill(&mut x);
    limits::fill(&mut x);
    consume::fill(&mut x);
    extra::fill(&mut x);
    b(extra::fold_u8(std::hint::black_box(Vec::new())));
    b(extra::fold_u16(std::hint::black_box(Vec::new())));
    b(extra::fold_u32(std::hint::black_box(Vec::new())));
    b(extra::fold_u64(std::hint::black_box(Vec::new())));
    b(extra::fold_i8(std::hint::black_box(Vec::new())));
    b(x);
    let s: &mut State = Box::leak(Box::new(State([0; 64])));
    let v = Batch { rows: b(Vec::new()), flag: b(0) };
    b(batch(&v, &b([0; 20]), s).is_ok());
}


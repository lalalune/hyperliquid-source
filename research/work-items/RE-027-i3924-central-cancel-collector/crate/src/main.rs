//! MIT, RE-027 #3924. Node #115 central cancel-batch collectors: client conversion (0x231aec0)
//! and result collector (0x231d1c0). Row, request and result layouts follow
//! RE-010-node115-cancel-batches and RE-006-i3915-client-batch-collect. No order execution.
use std::hint::black_box;
use std::mem::MaybeUninit;
use std::vec::IntoIter;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

type Key = [u8; 20];
#[derive(Clone)]
#[repr(C)]
pub struct Request<I>(I, u32);
#[repr(C)]
pub struct Action<I>(Vec<Request<I>>, u8);
#[repr(C)]
pub struct State {
    head: [u8; 96],
    current: [u32; 3],
    gap: [u8; 0xb50 - 108],
    count: u64,
    rest: [u8; 0x4288 - 0xb50 - 8],
    saved: [u32; 3],
}
#[repr(u16)]
pub enum Error {
    Small = 0,
    Text(String),
    Opaque(Box<dyn std::any::Any + Send>) = 3,
    Long(MaybeUninit<[usize; 2]>, usize) = 0x158,
    Big([u128; 6]) = 417,
}
pub enum Id {
    Numeric(u64),
    Client([u8; 16]),
}
#[repr(C)]
pub struct Row(u32, Id);
type Item = Option<Error>;
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Kind {
    Action(u8),
    Numeric = 2,
    Client = 3,
}

/// Bulk stand-in for the rest of the node's crate. It is never part of a
/// comparison; it only gives rustc's codegen-unit merging realistic weights.
macro_rules! unit {
    ($n:ident) => {
        #[inline(never)]
        pub fn $n(x: &mut [u64; 8]) {
            x[0] = std::hint::black_box(x[0]).wrapping_mul(3); x[1] = std::hint::black_box(x[3]).wrapping_mul(4); x[2] = std::hint::black_box(x[6]).wrapping_mul(5); x[3] = std::hint::black_box(x[1]).wrapping_mul(6); x[4] = std::hint::black_box(x[4]).wrapping_mul(7); x[5] = std::hint::black_box(x[7]).wrapping_mul(8); x[6] = std::hint::black_box(x[2]).wrapping_mul(9); x[7] = std::hint::black_box(x[5]).wrapping_mul(10); x[0] = std::hint::black_box(x[0]).wrapping_mul(11); x[1] = std::hint::black_box(x[3]).wrapping_mul(12); x[2] = std::hint::black_box(x[6]).wrapping_mul(13); x[3] = std::hint::black_box(x[1]).wrapping_mul(14); x[4] = std::hint::black_box(x[4]).wrapping_mul(15); x[5] = std::hint::black_box(x[7]).wrapping_mul(16); x[6] = std::hint::black_box(x[2]).wrapping_mul(17); x[7] = std::hint::black_box(x[5]).wrapping_mul(18); x[0] = std::hint::black_box(x[0]).wrapping_mul(19); x[1] = std::hint::black_box(x[3]).wrapping_mul(20); x[2] = std::hint::black_box(x[6]).wrapping_mul(21); x[3] = std::hint::black_box(x[1]).wrapping_mul(22); x[4] = std::hint::black_box(x[4]).wrapping_mul(23); x[5] = std::hint::black_box(x[7]).wrapping_mul(24); x[6] = std::hint::black_box(x[2]).wrapping_mul(25); x[7] = std::hint::black_box(x[5]).wrapping_mul(26); x[0] = std::hint::black_box(x[0]).wrapping_mul(27); x[1] = std::hint::black_box(x[3]).wrapping_mul(28); x[2] = std::hint::black_box(x[6]).wrapping_mul(29); x[3] = std::hint::black_box(x[1]).wrapping_mul(30); x[4] = std::hint::black_box(x[4]).wrapping_mul(31); x[5] = std::hint::black_box(x[7]).wrapping_mul(32); x[6] = std::hint::black_box(x[2]).wrapping_mul(33); x[7] = std::hint::black_box(x[5]).wrapping_mul(34); x[0] = std::hint::black_box(x[0]).wrapping_mul(35); x[1] = std::hint::black_box(x[3]).wrapping_mul(36); x[2] = std::hint::black_box(x[6]).wrapping_mul(37); x[3] = std::hint::black_box(x[1]).wrapping_mul(38); x[4] = std::hint::black_box(x[4]).wrapping_mul(39); x[5] = std::hint::black_box(x[7]).wrapping_mul(40); x[6] = std::hint::black_box(x[2]).wrapping_mul(41); x[7] = std::hint::black_box(x[5]).wrapping_mul(42); x[0] = std::hint::black_box(x[0]).wrapping_mul(43); x[1] = std::hint::black_box(x[3]).wrapping_mul(44); x[2] = std::hint::black_box(x[6]).wrapping_mul(45); x[3] = std::hint::black_box(x[1]).wrapping_mul(46); x[4] = std::hint::black_box(x[4]).wrapping_mul(47); x[5] = std::hint::black_box(x[7]).wrapping_mul(48); x[6] = std::hint::black_box(x[2]).wrapping_mul(49); x[7] = std::hint::black_box(x[5]).wrapping_mul(50); x[0] = std::hint::black_box(x[0]).wrapping_mul(51); x[1] = std::hint::black_box(x[3]).wrapping_mul(52); x[2] = std::hint::black_box(x[6]).wrapping_mul(53); x[3] = std::hint::black_box(x[1]).wrapping_mul(54); x[4] = std::hint::black_box(x[4]).wrapping_mul(55); x[5] = std::hint::black_box(x[7]).wrapping_mul(56); x[6] = std::hint::black_box(x[2]).wrapping_mul(57); x[7] = std::hint::black_box(x[5]).wrapping_mul(58); x[0] = std::hint::black_box(x[0]).wrapping_mul(59); x[1] = std::hint::black_box(x[3]).wrapping_mul(60); x[2] = std::hint::black_box(x[6]).wrapping_mul(61); x[3] = std::hint::black_box(x[1]).wrapping_mul(62); x[4] = std::hint::black_box(x[4]).wrapping_mul(63); x[5] = std::hint::black_box(x[7]).wrapping_mul(64); x[6] = std::hint::black_box(x[2]).wrapping_mul(65); x[7] = std::hint::black_box(x[5]).wrapping_mul(66); x[0] = std::hint::black_box(x[0]).wrapping_mul(67); x[1] = std::hint::black_box(x[3]).wrapping_mul(68); x[2] = std::hint::black_box(x[6]).wrapping_mul(69); x[3] = std::hint::black_box(x[1]).wrapping_mul(70); x[4] = std::hint::black_box(x[4]).wrapping_mul(71); x[5] = std::hint::black_box(x[7]).wrapping_mul(72); x[6] = std::hint::black_box(x[2]).wrapping_mul(73); x[7] = std::hint::black_box(x[5]).wrapping_mul(74); x[0] = std::hint::black_box(x[0]).wrapping_mul(75); x[1] = std::hint::black_box(x[3]).wrapping_mul(76); x[2] = std::hint::black_box(x[6]).wrapping_mul(77); x[3] = std::hint::black_box(x[1]).wrapping_mul(78); x[4] = std::hint::black_box(x[4]).wrapping_mul(79); x[5] = std::hint::black_box(x[7]).wrapping_mul(80); x[6] = std::hint::black_box(x[2]).wrapping_mul(81); x[7] = std::hint::black_box(x[5]).wrapping_mul(82); x[0] = std::hint::black_box(x[0]).wrapping_mul(83); x[1] = std::hint::black_box(x[3]).wrapping_mul(84); x[2] = std::hint::black_box(x[6]).wrapping_mul(85); x[3] = std::hint::black_box(x[1]).wrapping_mul(86); x[4] = std::hint::black_box(x[4]).wrapping_mul(87); x[5] = std::hint::black_box(x[7]).wrapping_mul(88); x[6] = std::hint::black_box(x[2]).wrapping_mul(89); x[7] = std::hint::black_box(x[5]).wrapping_mul(90); x[0] = std::hint::black_box(x[0]).wrapping_mul(91); x[1] = std::hint::black_box(x[3]).wrapping_mul(92); x[2] = std::hint::black_box(x[6]).wrapping_mul(93); x[3] = std::hint::black_box(x[1]).wrapping_mul(94); x[4] = std::hint::black_box(x[4]).wrapping_mul(95); x[5] = std::hint::black_box(x[7]).wrapping_mul(96); x[6] = std::hint::black_box(x[2]).wrapping_mul(97); x[7] = std::hint::black_box(x[5]).wrapping_mul(98); x[0] = std::hint::black_box(x[0]).wrapping_mul(99); x[1] = std::hint::black_box(x[3]).wrapping_mul(100); x[2] = std::hint::black_box(x[6]).wrapping_mul(101); x[3] = std::hint::black_box(x[1]).wrapping_mul(102); x[4] = std::hint::black_box(x[4]).wrapping_mul(103); x[5] = std::hint::black_box(x[7]).wrapping_mul(104); x[6] = std::hint::black_box(x[2]).wrapping_mul(105); x[7] = std::hint::black_box(x[5]).wrapping_mul(106); x[0] = std::hint::black_box(x[0]).wrapping_mul(107); x[1] = std::hint::black_box(x[3]).wrapping_mul(108); x[2] = std::hint::black_box(x[6]).wrapping_mul(109); x[3] = std::hint::black_box(x[1]).wrapping_mul(110); x[4] = std::hint::black_box(x[4]).wrapping_mul(111); x[5] = std::hint::black_box(x[7]).wrapping_mul(112); x[6] = std::hint::black_box(x[2]).wrapping_mul(113); x[7] = std::hint::black_box(x[5]).wrapping_mul(114); x[0] = std::hint::black_box(x[0]).wrapping_mul(115); x[1] = std::hint::black_box(x[3]).wrapping_mul(116); x[2] = std::hint::black_box(x[6]).wrapping_mul(117); x[3] = std::hint::black_box(x[1]).wrapping_mul(118); x[4] = std::hint::black_box(x[4]).wrapping_mul(119); x[5] = std::hint::black_box(x[7]).wrapping_mul(120); x[6] = std::hint::black_box(x[2]).wrapping_mul(121); x[7] = std::hint::black_box(x[5]).wrapping_mul(122); x[0] = std::hint::black_box(x[0]).wrapping_mul(123); x[1] = std::hint::black_box(x[3]).wrapping_mul(124); x[2] = std::hint::black_box(x[6]).wrapping_mul(125); x[3] = std::hint::black_box(x[1]).wrapping_mul(126); x[4] = std::hint::black_box(x[4]).wrapping_mul(127); x[5] = std::hint::black_box(x[7]).wrapping_mul(128); x[6] = std::hint::black_box(x[2]).wrapping_mul(129); x[7] = std::hint::black_box(x[5]).wrapping_mul(130); x[0] = std::hint::black_box(x[0]).wrapping_mul(131); x[1] = std::hint::black_box(x[3]).wrapping_mul(132); x[2] = std::hint::black_box(x[6]).wrapping_mul(133); x[3] = std::hint::black_box(x[1]).wrapping_mul(134); x[4] = std::hint::black_box(x[4]).wrapping_mul(135); x[5] = std::hint::black_box(x[7]).wrapping_mul(136); x[6] = std::hint::black_box(x[2]).wrapping_mul(137); x[7] = std::hint::black_box(x[5]).wrapping_mul(138); x[0] = std::hint::black_box(x[0]).wrapping_mul(139); x[1] = std::hint::black_box(x[3]).wrapping_mul(140); x[2] = std::hint::black_box(x[6]).wrapping_mul(141); x[3] = std::hint::black_box(x[1]).wrapping_mul(142); x[4] = std::hint::black_box(x[4]).wrapping_mul(143); x[5] = std::hint::black_box(x[7]).wrapping_mul(144); x[6] = std::hint::black_box(x[2]).wrapping_mul(145); x[7] = std::hint::black_box(x[5]).wrapping_mul(146); x[0] = std::hint::black_box(x[0]).wrapping_mul(147); x[1] = std::hint::black_box(x[3]).wrapping_mul(148); x[2] = std::hint::black_box(x[6]).wrapping_mul(149); x[3] = std::hint::black_box(x[1]).wrapping_mul(150); x[4] = std::hint::black_box(x[4]).wrapping_mul(151); x[5] = std::hint::black_box(x[7]).wrapping_mul(152);
        }
    };
}

mod predicates {
    use super::*;
    unit!(fill_predicates);
    #[inline(never)]
    pub fn first(k: &Key) -> bool {
        black_box(k)[0] == 1
    }
    #[inline(never)]
    pub fn second(k: &Key) -> bool {
        black_box(k)[0] == 2
    }
}
use predicates::{first, second};

mod collection {
    use super::*;
    unit!(fill_collection);
    // Opaque per-item cancellation boundary. No implementation credit.
    #[inline(never)]
    pub fn item(s: &mut State, kind: Kind, params: &(&Key, &u32, &Id, &u8)) -> Result<(), Error> {
        black_box((s, kind, params));
        if black_box(false) {
            panic!()
        }
        black_box(Ok(()))
    }
}

mod guard {
    use super::*;
    unit!(fill_guard);
    pub fn checked<I>(rows: Vec<Request<I>>) -> Result<IntoIter<Request<I>>, Error> {
        let n = rows.len();
        if n <= 10000 {
            Ok(rows.into_iter())
        } else {
            Err(Error::Long(MaybeUninit::uninit(), n))
        }
    }
}
use guard::checked;

unit!(fill_root);
#[inline(never)]
pub fn cancel(s: &mut State, k: &Key, action: Action<u64>) -> Result<Vec<Item>, Error> {
    let input = checked(action.0)?;
    let rows = input
        .map(|Request(id, asset)| Row(asset, Id::Numeric(id)))
        .collect();
    Ok(finish(s, k, rows, action.1, Kind::Numeric))
}
#[inline(never)]
pub fn cancel_client(s: &mut State, k: &Key, action: Action<[u8; 16]>) -> Result<Vec<Item>, Error> {
    let input = checked(action.0)?;
    let rows = input
        .map(|Request(id, asset)| Row(asset, Id::Client(id)))
        .collect();
    Ok(finish(s, k, rows, action.1, Kind::Client))
}

mod end {
    use super::*;
    unit!(fill_end);
    pub fn finish(s: &mut State, k: &Key, rows: Vec<Row>, flag: u8, kind: Kind) -> Vec<Item> {
        s.count = s.count.saturating_add(rows.len() as u64);
        if first(k) || second(k) {
            s.saved = s.current
        }
        // Compared: Vec<Item> SpecFromIterNested::from_iter at 0x231d1c0.
        rows.into_iter()
            .map(|Row(asset, id)| {
                let res = collection::item(s, kind, &(k, &asset, &id, &flag));
                match res {
                    Ok(()) => None,
                    Err(e) => Some(e),
                }
            })
            .collect()
    }
}
use end::finish;

mod extra {
    unit!(fill_extra);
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
    let mut x = black_box([1u64; 8]);
    fill_root(&mut x);
    predicates::fill_predicates(&mut x);
    collection::fill_collection(&mut x);
    guard::fill_guard(&mut x);
    end::fill_end(&mut x);
    extra::fill_extra(&mut x);
    black_box(extra::fold_u8(black_box(Vec::new())));
    black_box(extra::fold_u16(black_box(Vec::new())));
    black_box(extra::fold_u32(black_box(Vec::new())));
    black_box(extra::fold_u64(black_box(Vec::new())));
    black_box(extra::fold_i8(black_box(Vec::new())));
    black_box(x);
    let s: &mut State = Box::leak(unsafe { Box::<State>::new_zeroed().assume_init() });
    let out = cancel(s, &black_box([0; 20]), Action(black_box(Vec::new()), black_box(0)));
    black_box(out.map(|v| v.len()).unwrap_or(0));
    let out = cancel_client(s, &black_box([0; 20]), Action(black_box(Vec::new()), black_box(0)));
    black_box(out.map(|v| v.len()).unwrap_or(0));
}


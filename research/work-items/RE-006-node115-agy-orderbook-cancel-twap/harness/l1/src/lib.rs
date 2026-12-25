#![forbid(unsafe_code)]
use std::any::Any;
use std::num::NonZeroU32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Time {
    pub a: NonZeroU32,
    pub b: u32,
    pub c: u32,
}

#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn Any + Send>) = 6,
    Msg7(String) = 7,
    List8(Vec<String>) = 8,
    Dyn9(Box<dyn Any + Send>) = 9,
    Msg10(String) = 10,
    List11(Vec<String>) = 11,
    Dyn12(Box<dyn Any + Send>) = 12,
    SpotDisabled = 0x108,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}

impl std::fmt::Debug for L1Err {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("L1Err")
    }
}

#[derive(Clone, Copy)]
pub enum OuterAsset {
    Perp(usize),
    Spot(usize),
}

#[repr(C)]
pub struct TwapInner {
    pub words: [u64; 13],
}

pub enum TwapRemoved {
    Active(TwapInner),
    Finished(TwapInner),
}

pub struct TwapState {
    pub coin: String,
    pub words: [u64; 11],
    pub flag: bool,
}
const _: () = assert!(core::mem::size_of::<TwapState>() == 0x78);

pub enum TwapStatus {
    Error(String),
    Activated,
    Terminated,
}

pub struct TwapCancelEvent {
    pub user: [u8; 20],
    pub time: Time,
    pub state: TwapState,
    pub status: TwapStatus,
    pub twap_id: u64,
}
const _: () = assert!(core::mem::size_of::<TwapCancelEvent>() == 0xb8);

#[repr(u64)]
pub enum OuterDiff2b8 {
    V0([u64; 86]) = 0,
    V1(String) = 1,
    V2(Vec<String>) = 2,
    V3(Box<dyn Any + Send>) = 3,
    TwapCancel(TwapCancelEvent) = 4,
    V5(String) = 5,
    V6(Vec<String>) = 6,
    V7(Box<dyn Any + Send>) = 7,
    V8(String) = 8,
    V9(Vec<String>) = 9,
}
const _: () = assert!(core::mem::size_of::<OuterDiff2b8>() == 0x2b8);

#[repr(u64)]
pub enum OuterDiff2c8 {
    V0([u64; 88]) = 0,
    V1(String) = 1,
    V2(Vec<String>) = 2,
    V3(Box<dyn Any + Send>) = 3,
    TwapCancel(TwapCancelEvent) = 4,
    V5(String) = 5,
    V6(Vec<String>) = 6,
    V7(Box<dyn Any + Send>) = 7,
    V8(String) = 8,
    V9(Vec<String>) = 9,
}
const _: () = assert!(core::mem::size_of::<OuterDiff2c8>() == 0x2c8);

#[repr(C)]
pub struct PerpDex {
    pub data: [u64; 162],
}

#[repr(C)]
pub struct TwapTracker {
    pub data: [u64; 15],
}

#[repr(C)]
pub struct PerpBooks {
    pub pad: [u8; 0x188],
    pub twap_tracker: TwapTracker,
}

#[repr(C)]
pub struct SpotMeta {
    pub data: [u64; 16],
}

#[repr(transparent)]
pub struct PerpBooksVec(pub Vec<PerpBooks>);

#[repr(transparent)]
pub struct PerpDexs(pub Vec<PerpDex>);
impl PerpDexs {
    #[inline]
    pub fn get(&self, pdi: usize) -> &PerpDex {
        self.0.get(pdi).ok_or(L1Err::UnknownPdi).unwrap()
    }
}

#[inline(never)]
pub fn force_push_2b8(v: &mut Vec<OuterDiff2b8>, x: OuterDiff2b8) {
    v.push(x);
}

#[inline(never)]
pub fn force_push_2c8(v: &mut Vec<OuterDiff2c8>, x: OuterDiff2c8) {
    v.push(x);
}

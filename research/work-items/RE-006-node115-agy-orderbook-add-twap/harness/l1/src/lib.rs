#![forbid(unsafe_code)]
use std::any::Any;
use std::hint::black_box;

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
    Mode(u8) = 0x193,
    Last = 0x1a1,
}

impl std::fmt::Debug for L1Err {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("L1Err")
    }
}

#[derive(Clone, Copy)]
pub struct Perp(pub usize);
#[derive(Clone, Copy)]
pub struct Spot(pub usize);

#[repr(u64)]
#[derive(Clone, Copy)]
pub enum OuterAsset {
    Perp(Perp) = 0,
    Spot(Spot) = 1,
    Other(Perp) = 2,
}

#[derive(Copy, Clone)]
pub struct User(pub [u8; 20]);

#[repr(C)]
pub struct PairOptStr {
    pub a: Option<String>,
    pub pad: u64,
    pub b: Option<String>,
}

pub struct OptPairOptStr(pub Option<PairOptStr>);

pub struct TwapAction {
    pub asset: u32,
    pub is_buy: bool,
    pub sz: u64,
    pub duration_mins: u64,
    pub reduce_only: bool,
    pub randomize: bool,
    pub opt_pair: OptPairOptStr,
}

pub struct TwapOrder<A> {
    pub opt_pair: OptPairOptStr,
    pub asset: A,
    pub is_buy: bool,
    pub sz: u64,
    pub reduce_only: bool,
    pub duration_mins: u64,
    pub randomize: bool,
}

#[repr(C)]
pub struct PerpDex {
    pub data: [u64; 162],
}

#[repr(transparent)]
pub struct PerpDexs(pub Vec<PerpDex>);
impl PerpDexs {
    #[inline]
    pub fn get(&self, pdi: usize) -> &PerpDex {
        self.0.get(pdi).ok_or(L1Err::UnknownPdi).unwrap()
    }
}

#[repr(C)]
pub struct SpotMeta {
    pub pad: [u8; 0x40],
}

#[inline(never)]
pub fn resolve_asset(
    asset: u32,
    perp_dexs: &PerpDexs,
    spot_meta: &SpotMeta,
) -> Result<OuterAsset, L1Err> {
    black_box((asset, perp_dexs, spot_meta));
    if black_box(false) {
        return Err(L1Err::UnknownPdi);
    }
    if black_box(true) {
        Ok(OuterAsset::Perp(Perp(black_box(0))))
    } else {
        Ok(OuterAsset::Spot(Spot(black_box(1))))
    }
}

#[inline(never)]
pub fn check_perp_user(
    ch: &PerpDex,
    asset: Perp,
    mut user: User,
) -> Result<(), L1Err> {
    user.0[0] = black_box(user.0[0]);
    black_box((ch, asset.0, &mut user));
    if black_box(false) {
        return Err(L1Err::UnknownPdi);
    }
    Ok(())
}

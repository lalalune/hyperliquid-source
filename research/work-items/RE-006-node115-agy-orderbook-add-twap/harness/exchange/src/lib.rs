#![forbid(unsafe_code)]
use l1::*;
use std::hint::black_box;

pub trait ExLayout {
    fn perp_dexs(&self) -> &PerpDexs;
    fn spot_meta(&self) -> &SpotMeta;
    fn spot_disabled(&self) -> bool;
}

#[repr(C)]
pub struct ExM {
    pub pre_spot: [u8; 0x90],
    pub spot_meta: SpotMeta,
    pub mid: [u8; 0x7c0 - 0x90 - 0x40],
    pub perp_dexs: PerpDexs,
    pub tail: [u8; 0x42ac - 0x7c0 - 24],
    pub spot_disabled: bool,
}

#[repr(C)]
pub struct ExL {
    pub pre_spot: [u8; 0x90],
    pub spot_meta: SpotMeta,
    pub mid: [u8; 0x1330 - 0x90 - 0x40],
    pub perp_dexs: PerpDexs,
    pub tail: [u8; 0x4e1c - 0x1330 - 24],
    pub spot_disabled: bool,
}

impl ExLayout for ExM {
    #[inline(always)]
    fn perp_dexs(&self) -> &PerpDexs { &self.perp_dexs }
    #[inline(always)]
    fn spot_meta(&self) -> &SpotMeta { &self.spot_meta }
    #[inline(always)]
    fn spot_disabled(&self) -> bool { self.spot_disabled }
}

impl ExLayout for ExL {
    #[inline(always)]
    fn perp_dexs(&self) -> &PerpDexs { &self.perp_dexs }
    #[inline(always)]
    fn spot_meta(&self) -> &SpotMeta { &self.spot_meta }
    #[inline(always)]
    fn spot_disabled(&self) -> bool { self.spot_disabled }
}

#[inline(never)]
fn validate_perp<E: ExLayout>(twap: &TwapOrder<Perp>, user: &User, ex: &E) -> Result<(), L1Err> {
    black_box((twap, user, ex, 1u32));
    assert!(black_box(true));
    if black_box(false) { return Err(L1Err::UnknownPdi); }
    Ok(())
}

#[inline(never)]
fn apply_perp<E: ExLayout>(user: &User, mut twap: TwapOrder<Perp>, ex: &mut E) -> Result<u64, L1Err> {
    twap.asset = Perp(black_box(twap.asset.0));
    black_box((user, &mut twap, ex, 1u32));
    assert!(black_box(true));
    if black_box(false) { return Err(L1Err::UnknownPdi); }
    Ok(black_box(1))
}

#[inline(never)]
fn validate_spot<E: ExLayout>(twap: &TwapOrder<Spot>, user: &User, ex: &E) -> Result<(), L1Err> {
    black_box((twap, user, ex, 2u32));
    assert!(black_box(true));
    if black_box(false) { return Err(L1Err::UnknownPdi); }
    Ok(())
}

#[inline(never)]
fn apply_spot_ro<E: ExLayout>(user: &User, twap: TwapOrder<Spot>, ex: &mut E) -> Result<u64, L1Err> {
    let has = twap.opt_pair.0.is_some();
    black_box((user, has, twap.asset.0, twap.sz, twap.duration_mins, twap.is_buy, twap.reduce_only, twap.randomize, ex, 3u32));
    core::mem::forget(twap);
    assert!(black_box(true));
    if black_box(false) { return Err(L1Err::UnknownPdi); }
    Ok(black_box(2))
}

#[inline(never)]
fn apply_spot_rw<E: ExLayout>(user: &User, mut twap: TwapOrder<Spot>, ex: &mut E) -> Result<u64, L1Err> {
    twap.asset = Spot(black_box(twap.asset.0));
    black_box((user, &mut twap, ex, 4u32));
    assert!(black_box(true));
    if black_box(false) { return Err(L1Err::UnknownPdi); }
    Ok(black_box(3))
}

struct NoopGuard;
impl Drop for NoopGuard {
    #[inline(always)]
    fn drop(&mut self) {}
}

#[inline(always)]
fn ok_q(r: Result<u64, L1Err>) -> Result<u64, L1Err> {
    Ok(r?)
}

#[inline(always)]
fn add_twap_inner<E: ExLayout, const SPOT_RO: bool>(
    ex: &mut E,
    user: &User,
    action: TwapAction,
) -> Result<u64, L1Err> {
    let TwapAction { asset, is_buy, sz, duration_mins, reduce_only, randomize, opt_pair } = action;
    let outer_asset = match resolve_asset(asset, ex.perp_dexs(), ex.spot_meta()) {
        Ok(a) => a,
        Err(e) => return Err(e),
    };
    match outer_asset {
        OuterAsset::Perp(asset) | OuterAsset::Other(asset) => {
            let twap = TwapOrder { opt_pair, asset, is_buy, sz, reduce_only, duration_mins, randomize };
            match validate_perp(&twap, user, ex) {
                Ok(()) => {}
                Err(e) => return Err(e),
            }
            if !reduce_only {
                let pdi = asset.0 / 10000;
                let ch = ex.perp_dexs().get(pdi);
                match check_perp_user(ch, asset, *user) {
                    Ok(()) => {}
                    Err(e) => return Err(e),
                }
            }
            let r = apply_perp(user, twap, ex);
            let _g = NoopGuard;
            let res = ok_q(r);
            drop(_g);
            res
        }
        OuterAsset::Spot(asset) => {
            if ex.spot_disabled() {
                return Err(L1Err::SpotDisabled);
            }
            let twap = TwapOrder { opt_pair, asset, is_buy, sz, reduce_only, duration_mins, randomize };
            match validate_spot(&twap, user, ex) {
                Ok(()) => {}
                Err(e) => return Err(e),
            }
            let r = if SPOT_RO {
                apply_spot_ro(user, twap, ex)
            } else {
                apply_spot_rw(user, twap, ex)
            };
            let _g = NoopGuard;
            let res = ok_q(r);
            drop(_g);
            res
        }
    }
}

#[inline(never)]
pub fn add_twap_2c2e230(ex: &mut ExM, user: &User, action: TwapAction) -> Result<u64, L1Err> {
    add_twap_inner::<ExM, true>(ex, user, action)
}

#[inline(never)]
pub fn add_twap_556caa0(ex: &mut ExM, user: &User, action: TwapAction) -> Result<u64, L1Err> {
    add_twap_inner::<ExM, false>(ex, user, action)
}

#[inline(never)]
pub fn add_twap_556d0b0(ex: &mut ExL, user: &User, action: TwapAction) -> Result<u64, L1Err> {
    add_twap_inner::<ExL, false>(ex, user, action)
}

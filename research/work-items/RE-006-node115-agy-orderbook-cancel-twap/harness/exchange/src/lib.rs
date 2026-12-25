#![forbid(unsafe_code)]
use std::hint::black_box;
use l1::*;

#[repr(C)]
pub struct ExM {
    pub pad0: [u8; 0x60],
    pub time: Time,
    pub pad1: [u8; 0x90 - 0x60 - 12],
    pub spot_meta: SpotMeta,
    pub pad2: [u8; 0x7c0 - 0x90 - 128],
    pub perp_dexs: PerpDexs,
    pub pad3: [u8; 0x3ac0 - 0x7c0 - 24],
    pub perp_books: PerpBooksVec,
    pub pad4: [u8; 0x3ce8 - 0x3ac0 - 24],
    pub spot_twap_tracker: TwapTracker,
    pub pad5: [u8; 0x42ac - 0x3ce8 - 0x78],
    pub spot_disabled: bool,
}

#[repr(C)]
pub struct ExL {
    pub pad0: [u8; 0x60],
    pub time: Time,
    pub pad1: [u8; 0x90 - 0x60 - 12],
    pub spot_meta: SpotMeta,
    pub pad2: [u8; 0x1330 - 0x90 - 128],
    pub perp_dexs: PerpDexs,
    pub pad3: [u8; 0x4630 - 0x1330 - 24],
    pub perp_books: PerpBooksVec,
    pub pad4: [u8; 0x4858 - 0x4630 - 24],
    pub spot_twap_tracker: TwapTracker,
    pub pad5: [u8; 0x4e1c - 0x4858 - 0x78],
    pub spot_disabled: bool,
}

trait ExchangeLayout: Sized {
    fn time(&self) -> Time;
    fn spot_disabled(&self) -> bool;
    fn spot_split(&mut self) -> (&mut TwapTracker, &SpotMeta);
    fn perp_split(&mut self) -> (&mut [PerpBooks], &PerpDexs);
}

impl ExchangeLayout for ExM {
    #[inline(always)]
    fn time(&self) -> Time {
        self.time
    }
    #[inline(always)]
    fn spot_disabled(&self) -> bool {
        self.spot_disabled
    }
    #[inline(always)]
    fn spot_split(&mut self) -> (&mut TwapTracker, &SpotMeta) {
        (&mut self.spot_twap_tracker, &self.spot_meta)
    }
    #[inline(always)]
    fn perp_split(&mut self) -> (&mut [PerpBooks], &PerpDexs) {
        (self.perp_books.0.as_mut_slice(), &self.perp_dexs)
    }
}

impl ExchangeLayout for ExL {
    #[inline(always)]
    fn time(&self) -> Time {
        self.time
    }
    #[inline(always)]
    fn spot_disabled(&self) -> bool {
        self.spot_disabled
    }
    #[inline(always)]
    fn spot_split(&mut self) -> (&mut TwapTracker, &SpotMeta) {
        (&mut self.spot_twap_tracker, &self.spot_meta)
    }
    #[inline(always)]
    fn perp_split(&mut self) -> (&mut [PerpBooks], &PerpDexs) {
        (self.perp_books.0.as_mut_slice(), &self.perp_dexs)
    }
}

#[inline(never)]
fn remove_perp(t: &mut TwapTracker, mut user: [u8; 20], twap_id: u64) -> Result<TwapRemoved, L1Err> {
    user[0] ^= 1;
    t.data[0] ^= twap_id;
    black_box((t, user, twap_id));
    assert!(black_box(true));
    if black_box(true) {
        Ok(TwapRemoved::Active(TwapInner { words: [0; 13] }))
    } else {
        Err(L1Err::UnknownPdi)
    }
}

#[inline(never)]
fn remove_spot(t: &mut TwapTracker, mut user: [u8; 20], twap_id: u64) -> Result<TwapRemoved, L1Err> {
    user[0] ^= 1;
    t.data[0] ^= twap_id;
    black_box((t, user, twap_id));
    assert!(black_box(true));
    if black_box(true) {
        Ok(TwapRemoved::Active(TwapInner { words: [0; 13] }))
    } else {
        Err(L1Err::UnknownPdi)
    }
}

#[inline(never)]
fn perp_state_active(inner: &TwapInner, meta: &PerpDex) -> TwapState {
    black_box((inner, meta));
    assert!(black_box(true));
    TwapState { coin: String::new(), words: [0; 11], flag: false }
}

#[inline(never)]
fn perp_state_finished(inner: &TwapInner, meta: &PerpDex) -> TwapState {
    black_box((inner, meta));
    assert!(black_box(true));
    TwapState { coin: String::new(), words: [0; 11], flag: false }
}

#[inline(never)]
fn spot_state_active(inner: &TwapInner, meta: &SpotMeta) -> TwapState {
    black_box((inner, meta));
    assert!(black_box(true));
    TwapState { coin: String::new(), words: [0; 11], flag: false }
}

#[inline(never)]
fn spot_state_finished(inner: &TwapInner, meta: &SpotMeta) -> TwapState {
    black_box((inner, meta));
    assert!(black_box(true));
    TwapState { coin: String::new(), words: [0; 11], flag: false }
}

#[inline(never)]
fn flush_perp<E>(mut evs: Vec<OuterDiff2b8>, pdi: usize, ex: &mut E) {
    black_box((&mut evs, pdi, ex));
    assert!(black_box(true));
}

#[inline(never)]
fn flush_spot<E>(mut evs: Vec<OuterDiff2c8>, ex: &mut E) {
    black_box((&mut evs, ex));
    assert!(black_box(true));
}

#[inline(always)]
fn cancel_perp<E: ExchangeLayout>(ex: &mut E, user: &[u8; 20], p: usize, twap_id: u64) -> Result<(), L1Err> {
    let time = ex.time();
    let pdi = p / 10_000;
    let (books_slice, perp_dexs) = ex.perp_split();
    let _ = books_slice.get(pdi).ok_or(L1Err::UnknownPdi).unwrap();
    let mut evs: Vec<OuterDiff2b8> = Vec::new();
    let meta = perp_dexs.get(pdi);
    let res = match remove_perp(&mut books_slice[pdi].twap_tracker, *user, twap_id) {
        Err(e) => Err(e),
        Ok(removed) => {
            evs.push(OuterDiff2b8::TwapCancel(TwapCancelEvent {
                user: *user,
                time,
                state: match &removed {
                    TwapRemoved::Finished(inner) => perp_state_finished(inner, meta),
                    TwapRemoved::Active(inner) => perp_state_active(inner, meta),
                },
                status: TwapStatus::Terminated,
                twap_id,
            }));
            Ok(())
        }
    };
    flush_perp(evs, pdi, ex);
    res
}

#[inline(always)]
fn cancel_spot<E: ExchangeLayout>(ex: &mut E, user: &[u8; 20], twap_id: u64) -> Result<(), L1Err> {
    if ex.spot_disabled() {
        return Err(L1Err::SpotDisabled);
    }
    let time = ex.time();
    let mut evs: Vec<OuterDiff2c8> = Vec::new();
    let (tracker, meta) = ex.spot_split();
    let res = match remove_spot(tracker, *user, twap_id) {
        Err(e) => Err(e),
        Ok(removed) => {
            evs.push(OuterDiff2c8::TwapCancel(TwapCancelEvent {
                user: *user,
                time,
                state: match &removed {
                    TwapRemoved::Finished(inner) => spot_state_finished(inner, meta),
                    TwapRemoved::Active(inner) => spot_state_active(inner, meta),
                },
                status: TwapStatus::Terminated,
                twap_id,
            }));
            Ok(())
        }
    };
    flush_spot(evs, ex);
    res
}

#[inline(always)]
fn cancel_twap<E: ExchangeLayout>(ex: &mut E, user: &[u8; 20], asset: OuterAsset, twap_id: u64) -> Result<(), L1Err> {
    match asset {
        OuterAsset::Perp(p) => cancel_perp(ex, user, p, twap_id),
        OuterAsset::Spot(_) => cancel_spot(ex, user, twap_id),
    }
}

#[inline(never)]
pub fn cancel_twap_exm(ex: &mut ExM, user: &[u8; 20], asset: OuterAsset, twap_id: u64) -> Result<(), L1Err> {
    cancel_twap(ex, user, asset, twap_id)
}

#[inline(never)]
pub fn cancel_twap_exl(ex: &mut ExL, user: &[u8; 20], asset: OuterAsset, twap_id: u64) -> Result<(), L1Err> {
    cancel_twap(ex, user, asset, twap_id)
}

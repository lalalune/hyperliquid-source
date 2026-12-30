use base::{BolePool, Reserve};

const E14: u64 = 100_000_000_000_000;

const fn make_pow10() -> [f64; 256] {
    let mut t = [1.0f64; 256];
    let mut i = 1;
    while i < 256 {
        t[i] = t[i - 1] * 10.0;
        i += 1;
    }
    t
}

const POW10_WEI: [f64; 256] = make_pow10();
const POW10_PX: [f64; 256] = make_pow10();

#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub pad: [u64; 2],
}
const _: () = assert!(core::mem::size_of::<SpotInfo>() == 0x20);

#[repr(C)]
pub struct TokenSpec {
    pub pad0: [u8; 0x48],
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub pad1: [u8; 6],
    pub spots: Vec<usize>,
    pub pad2: [u8; 0x158 - 0x68],
}
const _: () = assert!(core::mem::size_of::<TokenSpec>() == 0x158);

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,
    pub tokens: Vec<TokenSpec>,
}

impl SpotMeta {
    #[inline]
    fn token_spec(&self, token: usize) -> &TokenSpec {
        self.tokens.get(token).unwrap()
    }
}

#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct ReserveView {
    pub utilization: Option<f64>,
    pub oracle_px: Option<f64>,
    pub total_supplied: Option<f64>,
    pub total_borrowed: Option<f64>,
    pub borrow_rate: f64,
    pub supply_rate: f64,
    pub mint_cap: f64,
    pub ltv: f64,
}
const _: () = assert!(core::mem::size_of::<Option<ReserveView>>() == 0x60);

#[inline]
fn wei_to_f64(raw: u64, wei_decimals: u8) -> f64 {
    (raw as f64) / POW10_WEI[wei_decimals as usize]
}

#[inline]
fn px_to_f64(raw: u64, px_decimals: u8) -> f64 {
    (raw as f64) / POW10_PX[px_decimals as usize]
}

#[inline]
fn mul_div_floor(a: u64, b: u64) -> Result<u64, u8> {
    let prod = (a as u128) * (b as u128);
    let q = prod / (E14 as u128);
    if q > u64::MAX as u128 {
        Err(3)
    } else if a == 0 && q != 0 {
        Err(2)
    } else {
        Ok(q as u64)
    }
}

#[inline]
fn mul_div_ceil_checked(a: u64, b: u64) -> Result<u64, u8> {
    let prod = (a as u128) * (b as u128);
    let q = prod / (E14 as u128);
    let r = prod % (E14 as u128);
    let total = q.wrapping_add(u128::from(r != 0));
    let total = u64::try_from(total).map_err(|_| 3u8)?;
    if a == 0 && total != 0 {
        Err(2)
    } else {
        Ok(total)
    }
}

#[inline]
fn utilization_e14(rec: &Reserve) -> Option<u64> {
    let borrowed = mul_div_ceil_checked(rec.total_borrowed_share, rec.borrow_index);
    let supplied = mul_div_floor(rec.total_supplied_share, rec.supply_index);
    let (Ok(borrowed), Ok(supplied)) = (borrowed, supplied) else {
        return None;
    };
    if supplied == 0 {
        return Some(0);
    }
    let ratio = ((borrowed as u128) * (E14 as u128)) / (supplied as u128);
    u64::try_from(ratio).ok().map(|v| v.min(E14))
}

#[inline(never)]
pub fn bole_reserve_view(token: usize, bole: &BolePool, meta: &SpotMeta) -> Option<ReserveView> {
    let res = bole.reserves.get(&token)?;
    let b_share = res.total_borrowed_share;
    let b_idx = res.borrow_index;
    let s_idx = res.supply_index;
    let s_share = res.total_supplied_share;
    let mut total_borrowed = None;
    if let Ok(v) = mul_div_floor(b_idx, b_share) {
        total_borrowed = Some(wei_to_f64(v, meta.token_spec(token).wei_decimals));
    }
    let mut total_supplied = None;
    if let Ok(v) = mul_div_floor(s_idx, s_share) {
        total_supplied = Some(wei_to_f64(v, meta.token_spec(token).wei_decimals));
    }

    let oracle_px = if token == 0 {
        Some(1.0)
    } else {
        let spec = meta.token_spec(token);
        let mut found = None;
        for &spot_id in &spec.spots {
            let info = &meta.spot_infos[spot_id];
            if info.tokens[1] == 0 {
                let usdc_wei = meta.token_spec(0).wei_decimals;
                let base_spec = meta.token_spec(info.tokens[0]);
                let dec = usdc_wei - base_spec.sz_decimals;
                found = Some(px_to_f64(res.oracle_px, dec));
                break;
            }
        }
        found
    };

    let borrow_rate = res.borrow_rate();
    let util_e14 = utilization_e14(res)?;
    let utilization = (util_e14 as f64) / (E14 as f64);
    let reserve_factor = (bole.reserve_factor as f64) / (E14 as f64);
    let supply_rate = (borrow_rate * utilization) * (1.0 - reserve_factor);
    let mint_cap = wei_to_f64(res.mint_cap, meta.token_spec(token).wei_decimals);
    let ltv = (if res.ltv_tag == 1 {
        res.ltv_val as f64
    } else {
        0.0
    }) / (E14 as f64);

    Some(ReserveView {
        utilization: Some(utilization),
        oracle_px,
        total_supplied,
        total_borrowed,
        borrow_rate,
        supply_rate,
        mint_cap,
        ltv,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::SmallMap;
    use std::collections::VecDeque;

    fn mk_token(sz_decimals: u8, wei_decimals: u8, spots: Vec<usize>) -> TokenSpec {
        TokenSpec {
            pad0: [0; 0x48],
            sz_decimals,
            wei_decimals,
            pad1: [0; 6],
            spots,
            pad2: [0; 0x158 - 0x68],
        }
    }

    fn mk_reserve(borrowed_share: u64, supplied_share: u64, oracle_px: u64) -> Reserve {
        Reserve {
            ltv_tag: 1,
            pad0: 0,
            ltv_val: 75_000_000_000_000,
            oracle_px,
            mint_cap: 1_000_000_000,
            pad1: [0; 0x20],
            total_borrowed_share: borrowed_share,
            pad2: [0; 0x10],
            borrow_index: E14,
            total_supplied_share: supplied_share,
            pad3: [0; 0x10],
            supply_index: E14,
            pad4: [0; 0x30],
        }
    }

    #[test]
    fn computes_usdc_and_spot_reserve_views() {
        let mut ring = VecDeque::new();
        ring.push_back((0, mk_reserve(200_000_000, 400_000_000, 0)));
        ring.push_back((1, mk_reserve(50_000_000, 100_000_000, 250_000_000)));
        let bole = BolePool {
            pad0: [0; 0x58],
            reserves: SmallMap::Small(ring),
            reserve_factor: 10_000_000_000_000, // 10%
        };
        let meta = SpotMeta {
            spot_infos: vec![SpotInfo {
                tokens: [1, 0],
                pad: [0; 2],
            }],
            tokens: vec![
                mk_token(2, 8, vec![]),
                mk_token(2, 6, vec![0]),
            ],
        };
        let v0 = bole_reserve_view(0, &bole, &meta).unwrap();
        assert_eq!(v0.oracle_px, Some(1.0));
        assert_eq!(v0.utilization, Some(0.5));
        assert_eq!(v0.total_borrowed, Some(2.0));
        assert_eq!(v0.total_supplied, Some(4.0));
        assert_eq!(v0.ltv, 0.75);

        let v1 = bole_reserve_view(1, &bole, &meta).unwrap();
        // dec = usdc_wei (8) - base.sz_decimals (2) = 6 => 250_000_000 / 1e6 = 250.0
        assert_eq!(v1.oracle_px, Some(250.0));
        assert_eq!(v1.utilization, Some(0.5));
        assert_eq!(v1.mint_cap, 1000.0);
        assert!(bole_reserve_view(99, &bole, &meta).is_none());
    }
}

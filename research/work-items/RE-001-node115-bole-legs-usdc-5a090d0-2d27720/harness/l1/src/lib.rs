#![forbid(unsafe_code)]
use bole_base::{BaseErr, BaseSide, BaseSideMap, Reserves};
use bole_qtys::{Usdc, Wei};
use bole_spot::{wei_to_usdc, SpotMeta};
use std::cell::Cell;
use std::hint::black_box;

#[repr(C)]
pub struct State {
    pub head: [u8; 0x90],
    pub spot_meta: SpotMeta,
    pub mid: [u8; 0x6c8 - 0x90 - std::mem::size_of::<SpotMeta>()],
    pub reserves: Reserves,
    pub mut_marker: Cell<u64>,
}

#[inline(never)]
pub fn bole_legs_usdc(
    legs: &BaseSideMap<Vec<(u64, Wei)>>,
    state: &State,
) -> BaseSideMap<Result<Usdc, BaseErr>> {
    BaseSideMap::new_direct(|side| {
        let mut total = Usdc(0);
        for &(token, wei) in &legs[side] {
            let reserve = state.reserves.reserve(token)?;
            let usdc = wei_to_usdc(
                wei.0,
                token,
                reserve.price,
                side == BaseSide::Borrow,
                &state.spot_meta,
            )
            .ok_or(BaseErr::WeiToUsdc)?;
            total.add_reported(Usdc(usdc));
        }
        Ok(total)
    })
}

#[inline(never)]
pub fn keep(state: &State, t: u64) -> u64 {
    black_box(bole_legs_usdc as *const ());
    bole_base::keep_map(&state.reserves, t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bole_base::{L1Map, Reserve};
    use std::collections::{BTreeMap, VecDeque};

    fn dummy_state(map: L1Map<u64, Reserve>) -> State {
        State {
            head: [0; 0x90],
            spot_meta: SpotMeta {
                pad: [0; 8],
                cell: Cell::new(0),
            },
            mid: [0; 0x6c8 - 0x90 - std::mem::size_of::<SpotMeta>()],
            reserves: Reserves { map },
            mut_marker: Cell::new(0),
        }
    }

    fn mk_reserve(price: u64) -> Reserve {
        Reserve {
            ltv: Some(80),
            price,
            rest: [0; 19],
        }
    }

    #[test]
    fn test_empty_and_small_large_reserves() {
        let mut dq = VecDeque::new();
        dq.push_back((1, mk_reserve(100)));
        let st_small = dummy_state(L1Map::Small(dq));

        let empty = BaseSideMap([vec![], vec![]]);
        let res = bole_legs_usdc(&empty, &st_small);
        assert!(matches!(res.0[0], Ok(Usdc(0))));
        assert!(matches!(res.0[1], Ok(Usdc(0))));

        let legs_ok = BaseSideMap([vec![(1, Wei(50)), (1, Wei(25))], vec![(1, Wei(10))]]);
        let res_ok = bole_legs_usdc(&legs_ok, &st_small);
        assert!(matches!(res_ok.0[0], Ok(Usdc(75))));
        assert!(matches!(res_ok.0[1], Ok(Usdc(10))));

        let legs_miss = BaseSideMap([vec![(99, Wei(1))], vec![]]);
        let res_miss = bole_legs_usdc(&legs_miss, &st_small);
        assert!(matches!(res_miss.0[0], Err(BaseErr::MissingReserve)));
        assert!(matches!(res_miss.0[1], Ok(Usdc(0))));

        let mut bt = BTreeMap::new();
        bt.insert(7, mk_reserve(200));
        let st_large = dummy_state(L1Map::Large(bt));
        let legs_large = BaseSideMap([vec![(7, Wei(42))], vec![(8, Wei(1))]]);
        let res_large = bole_legs_usdc(&legs_large, &st_large);
        assert!(matches!(res_large.0[0], Ok(Usdc(42))));
        assert!(matches!(res_large.0[1], Err(BaseErr::MissingReserve)));
    }
}

#![forbid(unsafe_code)]
use app::*;
use std::collections::VecDeque;
use std::hint::black_box;
fn main() {
    let root = Reserves {
        t: L1Map::Small(VecDeque::new()),
        u: true.into(),
        p: FpDecimal(0),
    };
    let _ = black_box(rmp_serde::to_vec(&root));
    black_box(Vec::<u64>::reserve as fn(_, usize));
    black_box(Vec::<[u64; 3]>::reserve as fn(_, usize));
    use rmp_serde::{
        encode::{Error, FallibleWriter},
        Serializer as S,
    };
    use serde::Serialize;
    black_box(Reserves::serialize::<&mut S<&mut FallibleWriter>> as fn(_, _) -> Result<(), Error>);
}
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(test)]
mod tests {
    use super::*;
    use rmp_serde::{to_vec, to_vec_named};
    use std::collections::BTreeMap;
    use std::mem::{offset_of, size_of};
    use std::num::NonZeroU64;

    fn row(price: u64) -> Reserve {
        Reserve {
            last_index_update_time: Time::default(),
            t: Wei::default(),
            capital_p: Wei::default(),
            pc: Wei::default(),
            capital_m: None,
            m: None,
            leg_to_state: LegMap::default(),
            yearly_rate_curve: RateCurve::default(),
            oracle_px: UsdcPx(UsdcPxPriv(NonZeroU64::new(price).unwrap())),
            ltv: None,
        }
    }

    #[test]
    fn layout_and_omission() {
        assert_eq!(offset_of!(Reserves, t), 0);
        assert_eq!(offset_of!(Reserves, p), 32);
        assert_eq!(offset_of!(Reserves, u), 40);
        assert_eq!(size_of::<(BoleToken, Reserve)>(), 184);
        assert_eq!(offset_of!((BoleToken, Reserve), 1), 8);
        let mut state = Reserves {
            u: false.into(),
            p: FpDecimal(0),
            t: L1Map::Small(VecDeque::new()),
        };
        assert_eq!(to_vec(&state).unwrap(), [0x92, 0, 0x90]);
        assert_eq!(to_vec_named(&state).unwrap(), b"\x82\xa1p\x00\xa1t\x90");
        state.u = true.into();
        state.p = FpDecimal(256);
        assert_eq!(to_vec(&state).unwrap(), [0x93, 0xc3, 0xcd, 1, 0, 0x90]);
        assert_eq!(
            to_vec_named(&state).unwrap(),
            b"\x83\xa1u\xc3\xa1p\xcd\x01\x00\xa1t\x90"
        );
    }

    #[test]
    fn named_reserve_under_t() {
        let state = Reserves {
            u: false.into(),
            p: FpDecimal(1),
            t: L1Map::Large(BTreeMap::from([(BoleToken(7), row(1))])),
        };
        let mut expected = b"\x82\xa1p\x01\xa1t\x91\x92\x07".to_vec();
        expected.extend(b"\x84\xa1l\x92\x81\xa1i\x00\x81\xa1i\x00\xa1y\x80\xa1o\x01\xa1v\xc0");
        assert_eq!(to_vec_named(&state).unwrap(), expected);
        assert_eq!(
            to_vec(&state).unwrap(),
            [0x92, 1, 0x91, 0x92, 7, 0x94, 0x92, 0x91, 0, 0x91, 0, 0x90, 1, 0xc0]
        );
    }

    #[test]
    fn wrapped_deque_and_tree() {
        for count in [15usize, 16] {
            let mut deque = VecDeque::with_capacity(count);
            for j in 0..count {
                deque.push_back((BoleToken(j), row(1)));
            }
            deque.pop_front();
            deque.push_back((BoleToken(count), row(1)));
            assert!(!deque.as_slices().1.is_empty());
            let tree = (1..=count).map(|j| (BoleToken(j), row(1))).collect();
            let value = |t| Reserves {
                u: true.into(),
                p: FpDecimal(127),
                t,
            };
            let small = value(L1Map::Small(deque));
            let large = value(L1Map::Large(tree));
            let enc = to_vec(&small).unwrap();
            assert_eq!(enc, to_vec(&large).unwrap());
            assert_eq!(to_vec_named(&small).unwrap(), to_vec_named(&large).unwrap());
            if count == 15 {
                assert_eq!(enc[3], 0x9f);
            } else {
                assert_eq!(&enc[3..6], &[0xdc, 0, 16]);
            }
        }
    }
}
